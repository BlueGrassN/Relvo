use std::io;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use relvo_core::guard::GuardModule;
#[cfg(target_os = "linux")]
use relvo_core::guard::SourceIpPolicy;
use relvo_core::sockopt::SocketOptions;
use relvo_core::udp::{
    PortMapping, SessionShard, UdpProxyConfig, UdpRelay, UdpRelayConfig, expand_udp_ports,
    pump_udp_replies, pump_udp_stream, touch,
};
use relvo_transport::frame::{FrameError, read_udp_dgram, write_udp_dgram};
#[cfg(target_os = "linux")]
use relvo_transport::proxy_proto::unwrap_udp_ppv2_endpoints;
use relvo_transport::proxy_proto::{ProxyProtoError, unwrap_udp_ppv2, wrap_udp_ppv2};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;
#[cfg(target_os = "linux")]
use tokio_util::sync::CancellationToken;

const DEADLINE: Duration = Duration::from_secs(3);

fn peer(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

#[test]
fn udp_port_ranges_map_one_to_one_and_many_to_one() {
    assert_eq!(
        expand_udp_ports(1000..=1002, PortMapping::OneToOne(65533), 3).unwrap(),
        [(1000, 65533), (1001, 65534), (1002, 65535)]
    );
    assert_eq!(
        expand_udp_ports(1000..=1002, PortMapping::ManyToOne(8765), 3).unwrap(),
        [(1000, 8765), (1001, 8765), (1002, 8765)]
    );
}

#[test]
fn udp_port_ranges_enforce_rule_plan_and_address_bounds() {
    assert_eq!(
        expand_udp_ports(1..=256, PortMapping::ManyToOne(53), 999)
            .unwrap()
            .len(),
        256
    );
    for (range, mapping, plan_cap) in [
        (1..=257, PortMapping::ManyToOne(53), 999),
        (1..=3, PortMapping::OneToOne(53), 2),
        (0..=1, PortMapping::ManyToOne(53), 2),
        (1..=1, PortMapping::ManyToOne(0), 1),
        (1..=1, PortMapping::OneToOne(53), 0),
        (1..=2, PortMapping::OneToOne(u16::MAX), 2),
    ] {
        assert_eq!(
            expand_udp_ports(range, mapping, plan_cap)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let (start, end) = (2, 1);
    assert!(expand_udp_ports(start..=end, PortMapping::ManyToOne(53), 3).is_err());
}

#[test]
fn udp_shard_ttl_refresh_cap_and_eviction() {
    let mut shard = SessionShard::new(NonZeroUsize::new(2).unwrap());
    let first = Arc::new(AtomicU64::new(1));
    let second = Arc::new(AtomicU64::new(2));
    assert_eq!(shard.insert(peer(1), first.clone(), "first"), None);
    assert_eq!(shard.insert(peer(2), second, "second"), None);

    // A reply can update activity without taking mutable access to the shard.
    touch(&first, 4);
    touch(&first, 3);
    assert_eq!(
        shard.insert(peer(3), Arc::new(AtomicU64::new(4)), "third"),
        Some("second")
    );
    assert_eq!(shard.get(peer(2)), None);
    assert_eq!(shard.get(peer(1)), Some(&"first"));
    assert_eq!(
        shard.insert(peer(1), Arc::new(AtomicU64::new(5)), "replacement"),
        Some("first")
    );
    assert_eq!(shard.get(peer(3)), Some(&"third"));

    let ttl = NonZeroU64::new(2).unwrap();
    assert_eq!(shard.expire(5, ttl).count(), 0);
    // A tick records activity anywhere within that second.
    assert_eq!(shard.expire(6, ttl).count(), 0);
    assert_eq!(shard.expire(7, ttl).collect::<Vec<_>>(), ["third"]);
    assert_eq!(shard.expire(8, ttl).collect::<Vec<_>>(), ["replacement"]);
    assert_eq!(shard.get(peer(1)), None);
}

#[test]
fn udp_shard_eviction_scan_is_bounded_and_approximates_lru() {
    // One `pop_oldest` call refreshes at most MAX_EVICT_SCAN (64) stale
    // candidates. With 200 sessions indexed at second 1, the first 64 in
    // heap order are refreshed to second 10; the heap top afterwards is
    // peer 65 (also second 10), so the victim is the oldest scanned
    // candidate (peer 1) even though peer 151 is the true oldest (second
    // 2) beyond the scan budget. Approximate LRU is the accepted trade-off
    // for bounded eviction cost; peer 151 must therefore survive.
    let mut shard = SessionShard::new(NonZeroUsize::new(200).unwrap());
    let mut activities = Vec::new();
    for port in 1..=200u16 {
        let activity = Arc::new(AtomicU64::new(1));
        activities.push(activity.clone());
        assert_eq!(shard.insert(peer(port), activity, port), None);
    }
    for (index, activity) in activities.iter().enumerate() {
        let port = u16::try_from(index).expect("test index must fit in u16") + 1;
        let now = if port <= 100 {
            10
        } else if port == 151 {
            2
        } else {
            9
        };
        touch(activity, now);
    }
    assert_eq!(
        shard.insert(peer(201), Arc::new(AtomicU64::new(10)), 201),
        Some(1)
    );
    assert_eq!(shard.get(peer(1)), None);
    assert_eq!(shard.get(peer(151)), Some(&151));
    assert_eq!(shard.get(peer(101)), Some(&101));
}

#[tokio::test]
async fn udp_stream_is_persistent_duplex_and_preserves_empty_datagrams() {
    timeout(DEADLINE, async {
        let (stream, mut remote) = tokio::io::duplex(8);
        let (send, requests) = mpsc::channel(1);
        let (replies, mut receive) = mpsc::channel(1);
        let pump = tokio::spawn(pump_udp_stream(stream, requests, replies));
        let mut payload = Vec::new();

        // The remote side can send first, while the local writer is awaiting work.
        write_udp_dgram(&mut remote, b"hello").await.unwrap();
        assert_eq!(receive.recv().await.unwrap(), &b"hello"[..]);
        for packet in [&b"fragmented over duplex"[..], &b""[..], &b"next"[..]] {
            send.send(Bytes::copy_from_slice(packet)).await.unwrap();
            assert_eq!(
                read_udp_dgram(&mut remote, &mut payload).await.unwrap(),
                Some(packet.len())
            );
            assert_eq!(payload, packet);
            write_udp_dgram(&mut remote, packet).await.unwrap();
            assert_eq!(receive.recv().await.unwrap(), packet);
        }
        drop(send);
        assert_eq!(
            read_udp_dgram(&mut remote, &mut payload).await.unwrap(),
            None
        );
        write_udp_dgram(&mut remote, b"last reply").await.unwrap();
        assert_eq!(receive.recv().await.unwrap(), &b"last reply"[..]);
        remote.shutdown().await.unwrap();
        assert!(receive.recv().await.is_none());
        pump.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_stream_rejects_truncation_while_writer_is_idle() {
    timeout(DEADLINE, async {
        let (stream, mut remote) = tokio::io::duplex(8);
        let (_send, requests) = mpsc::channel(1);
        let (replies, _receive) = mpsc::channel(1);
        let pump = tokio::spawn(pump_udp_stream(stream, requests, replies));
        remote.write_all(&[0, 2, b'x']).await.unwrap();
        remote.shutdown().await.unwrap();
        assert!(matches!(
            pump.await.unwrap(),
            Err(FrameError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof
        ));
    })
    .await
    .unwrap();
}

#[test]
fn udp_datagram_proxy_protocol_uses_the_physical_peer() {
    let claimed: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let actual = peer(3000);
    let listener = peer(2000);
    let packet = wrap_udp_ppv2(claimed, listener, b"payload").unwrap();
    let mut proxy = UdpProxyConfig {
        trusted_proxies: Some(vec!["192.0.2.0/24".parse().unwrap()]),
        send_v2: true,
    };
    assert!(matches!(
        proxy.accept_datagram(actual, &packet),
        Err(ProxyProtoError::UntrustedPeer(ip)) if ip == actual.ip()
    ));

    let loopback = "127.0.0.0/8".parse().unwrap();
    proxy.trusted_proxies = Some(vec![loopback]);
    assert!(matches!(
        proxy.accept_datagram(actual, b"payload"),
        Err(ProxyProtoError::InvalidHeader)
    ));
    let (client, payload) = proxy.accept_datagram(actual, &packet).unwrap();
    assert_eq!((client, payload), (claimed, &b"payload"[..]));
    let encoded = proxy
        .encode_datagram(client, listener, payload)
        .unwrap()
        .unwrap();
    assert_eq!(
        unwrap_udp_ppv2(&encoded, actual, &[loopback]).unwrap(),
        (Some(claimed), &b"payload"[..])
    );

    let off = UdpProxyConfig::default();
    assert_eq!(
        off.accept_datagram(actual, &packet).unwrap(),
        (actual, &packet[..])
    );
    assert!(
        off.encode_datagram(claimed, listener, payload)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn udp_full_cone_has_stable_source_port_and_accepts_an_alternate_sender() {
    timeout(DEADLINE, async {
        let listener = Arc::new(UdpSocket::bind(peer(0)).await.unwrap());
        let upstream = Arc::new(UdpSocket::bind(peer(0)).await.unwrap());
        let client = UdpSocket::bind(peer(0)).await.unwrap();
        let target = UdpSocket::bind(peer(0)).await.unwrap();
        let alternate = UdpSocket::bind(peer(0)).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let clock = Arc::new(AtomicU64::new(4));
        let activity = Arc::new(AtomicU64::new(1));
        let metrics = Arc::new(relvo_core::metrics::RuleMetrics::default());
        let replies = tokio::spawn({
            let (upstream, listener) = (upstream.clone(), listener.clone());
            let (clock, activity) = (clock.clone(), activity.clone());
            let metrics = metrics.clone();
            async move {
                pump_udp_replies(
                    &upstream,
                    &listener,
                    client_addr,
                    &clock,
                    &activity,
                    Some(metrics),
                )
                .await
            }
        });

        let mut buffer = [0; 64];
        for payload in [b"first".as_slice(), b"second"] {
            upstream
                .send_to(payload, target.local_addr().unwrap())
                .await
                .unwrap();
            let (size, source) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], payload);
            assert_eq!(source, upstream.local_addr().unwrap());
            alternate.send_to(payload, source).await.unwrap();
            let (size, source) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..size], payload);
            assert_eq!(source, listen_addr);
            assert_eq!(activity.load(Ordering::Relaxed), 4);
        }
        for _ in 0..10_000 {
            if metrics.raw_out.load() == 11 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(metrics.raw_out.load(), 11);
        replies.abort();
        assert!(replies.await.unwrap_err().is_cancelled());
    })
    .await
    .unwrap();
}

fn relay_config(target: SocketAddr) -> UdpRelayConfig {
    UdpRelayConfig {
        target,
        workers: NonZeroUsize::MIN,
        capacity: NonZeroUsize::MIN,
        idle: NonZeroU64::new(2).unwrap(),
        guard: Arc::new(GuardModule::default()),
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: None,
        listener_options: SocketOptions::default(),
    }
}

#[tokio::test]
async fn udp_direct_rejects_blocked_targets_before_opening_workers() {
    for (ip, port) in [
        ("::ffff:127.0.0.1", 1234),
        ("169.254.169.254", 1234),
        ("100.100.100.200", 1234),
        ("192.168.0.10", 25),
    ] {
        let mut config = relay_config(SocketAddr::new(ip.parse().unwrap(), port));
        config.allow_private_lan = true;
        let err = UdpRelay::bind(peer(0), config).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_direct_binds_a_reuseport_group_and_releases_it_on_cancel() {
    let mut config = relay_config("198.18.0.1:1234".parse().unwrap());
    config.workers = NonZeroUsize::new(2).unwrap();
    config.capacity = NonZeroUsize::new(3).unwrap();
    let (relay, address) = UdpRelay::bind(peer(0), config).unwrap();
    assert_eq!(relay.worker_count(), 2);
    assert_eq!(address.ip(), peer(0).ip());
    assert_ne!(address.port(), 0);
    assert_eq!(
        UdpSocket::bind(address).await.unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );

    let stop = CancellationToken::new();
    let task = tokio::spawn(relay.run(stop.clone()));
    tokio::task::yield_now().await;
    stop.cancel();
    timeout(DEADLINE, task).await.unwrap().unwrap().unwrap();
    let _rebound = UdpSocket::bind(address).await.unwrap();
}

#[cfg(target_os = "linux")]
fn assert_namespace_fixture() {
    let expected = std::env::var_os("RELVO_TEST_NETNS")
        .expect("set RELVO_TEST_NETNS from readlink /proc/self/ns/net inside the test namespace");
    let actual = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(
        actual.as_os_str(),
        expected.as_os_str(),
        "the tests must run in the namespace created by the fixture launcher"
    );

    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    assert_eq!(
        devices
            .lines()
            .skip(2)
            .map(|line| line.split_once(':').unwrap().0.trim())
            .collect::<Vec<_>>(),
        ["lo"]
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn udp_direct_proxy_guard_duplex_eviction_and_idle_expiry() {
    assert_namespace_fixture();
    timeout(Duration::from_secs(6), async {
        let upstream = UdpSocket::bind(peer(0)).await.unwrap();
        let target = SocketAddr::new(
            "198.18.0.1".parse().unwrap(),
            upstream.local_addr().unwrap().port(),
        );
        let mut config = relay_config(target);
        config.guard = Arc::new(GuardModule::new(
            SourceIpPolicy::parse(&["2001:db8:1::/64"], &[]).unwrap(),
            None,
        ));
        config.proxy = UdpProxyConfig {
            trusted_proxies: Some(vec!["127.0.0.0/8".parse().unwrap()]),
            send_v2: true,
        };
        config.egress_bind_ip = Some(peer(0).ip());
        let guard = config.guard.clone();
        let (relay, listen) = UdpRelay::bind(peer(0), config).unwrap();
        let stop = CancellationToken::new();
        let relay = tokio::spawn(relay.run(stop.clone()));
        let a = UdpSocket::bind(peer(0)).await.unwrap();
        let b = UdpSocket::bind(peer(0)).await.unwrap();
        // The physical relay listener and both clients use IPv4.
        let claimed = "[2001:db8:1::1]:1234".parse().unwrap();
        let claimed_destination = "[2001:db8:2::7]:3456".parse().unwrap();
        let first = wrap_udp_ppv2(claimed, claimed_destination, b"first").unwrap();
        let denied = wrap_udp_ppv2(peer(1234), listen, b"denied").unwrap();
        let mut buffer = [0; 128];

        a.send_to(&denied, listen).await.unwrap();
        assert!(
            timeout(Duration::from_millis(80), upstream.recv_from(&mut buffer))
                .await
                .is_err()
        );
        assert_eq!(guard.active_connections(), 0);

        a.send_to(&first, listen).await.unwrap();
        let (len, source) = upstream.recv_from(&mut buffer).await.unwrap();
        assert_eq!(
            unwrap_udp_ppv2_endpoints(&buffer[..len], source, &["127.0.0.0/8".parse().unwrap()])
                .unwrap(),
            (Some((claimed, claimed_destination)), &b"first"[..])
        );
        upstream.send_to(b"reply", source).await.unwrap();
        let (len, sender) = a.recv_from(&mut buffer).await.unwrap();
        assert_eq!((&buffer[..len], sender), (&b"reply"[..], listen));

        // Trusted-proxy mode decodes PPv2 on every packet; the second
        // datagram carries a fresh header for the same claimed client.
        let second = wrap_udp_ppv2(claimed, claimed_destination, b"raw second packet").unwrap();
        a.send_to(&second, listen).await.unwrap();
        let (len, second_source) = upstream.recv_from(&mut buffer).await.unwrap();
        assert_eq!(second_source, source);
        assert_eq!(&buffer[..len], b"raw second packet");

        // A different physical sender needs its own PPv2 handshake and permit.
        b.send_to(&first, listen).await.unwrap();
        let (_, replacement) = upstream.recv_from(&mut buffer).await.unwrap();
        wait_for_udp_permits(&guard, 1).await;
        let last_activity = tokio::time::Instant::now();
        upstream.send_to(b"only for b", replacement).await.unwrap();
        let (len, _) = b.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], b"only for b");
        a.send_to(b"expired source", listen).await.unwrap();
        assert!(
            timeout(Duration::from_millis(80), upstream.recv_from(&mut buffer))
                .await
                .is_err()
        );

        wait_for_udp_permits(&guard, 0).await;
        assert!(last_activity.elapsed() >= Duration::from_secs(2));
        b.send_to(b"idle expiry requires another header", listen)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(80), upstream.recv_from(&mut buffer))
                .await
                .is_err()
        );
        b.send_to(&first, listen).await.unwrap();
        upstream.recv_from(&mut buffer).await.unwrap();
        assert_eq!(guard.active_connections(), 1);
        stop.cancel();
        relay.await.unwrap().unwrap();
        assert_eq!(guard.active_connections(), 0);
        let _rebound = UdpSocket::bind(listen).await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
async fn wait_for_udp_permits(guard: &GuardModule, count: u32) {
    while guard.active_connections() != count {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(target_os = "linux")]
async fn observe_udp_association(
    client: &UdpSocket,
    listener: SocketAddr,
    target: &UdpSocket,
    payload: &[u8],
) -> SocketAddr {
    client.send_to(payload, listener).await.unwrap();
    let mut buffer = [0; 128];
    let (len, source) = target.recv_from(&mut buffer).await.unwrap();
    let header = wrap_udp_ppv2(client.local_addr().unwrap(), listener, payload).unwrap();
    // Either queue may have evicted the source under bounded churn.
    // A retained association must no longer prepend the header.
    if payload == b"again" {
        assert_eq!(&buffer[..len], payload);
    } else if payload == b"new" {
        assert_eq!(&buffer[..len], &header[..]);
    } else {
        assert!(&buffer[..len] == header.as_ref() || &buffer[..len] == payload);
    }
    source
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn udp_direct_uses_two_live_receive_queues_under_bounded_churn() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let target = UdpSocket::bind(peer(0)).await.unwrap();
        let alternate = UdpSocket::bind(peer(0)).await.unwrap();
        let upstream = SocketAddr::new(
            "198.18.0.1".parse().unwrap(),
            target.local_addr().unwrap().port(),
        );
        let mut config = relay_config(upstream);
        config.workers = NonZeroUsize::new(2).unwrap();
        config.capacity = NonZeroUsize::new(2).unwrap();
        config.idle = NonZeroU64::new(30).unwrap();
        config.proxy.send_v2 = true;
        let guard = config.guard.clone();
        let (relay, listen) = UdpRelay::bind(peer(0), config).unwrap();
        let stop = CancellationToken::new();
        let relay = tokio::spawn(relay.run(stop.clone()));

        let a = UdpSocket::bind(peer(0)).await.unwrap();
        let mut candidates = Vec::new();
        let mut stable = None;
        for _ in 0..64 {
            candidates.push(UdpSocket::bind(peer(0)).await.unwrap());
            let b = candidates.last().unwrap();
            let a_source = observe_udp_association(&a, listen, &target, b"open a").await;
            let b_source = observe_udp_association(b, listen, &target, b"open b").await;

            // Two simultaneous permits distinguish separate queues from
            // eviction, even when Linux reuses the same source port.
            let a_probe = observe_udp_association(&a, listen, &target, b"probe a").await;
            let b_probe = observe_udp_association(b, listen, &target, b"probe b").await;
            if a_probe == a_source && b_probe == b_source && guard.active_connections() == 2 {
                stable = Some((a_source, b_source));
                break;
            }
        }
        let (a_source, b_source) = stable.expect("both one-entry queues must retain a live peer");
        assert_ne!(a_source, b_source);
        wait_for_udp_permits(&guard, 2).await;

        let b = candidates.last().unwrap();
        let mut buffer = [0; 128];
        for (client, source, reply) in [(&a, a_source, b"for a"), (b, b_source, b"for b")] {
            // Connected direct upstreams only accept replies from the target.
            alternate.send_to(reply, source).await.unwrap();
            assert!(
                timeout(Duration::from_millis(150), client.recv(&mut [0; 128]))
                    .await
                    .is_err()
            );
            target.send_to(reply, source).await.unwrap();
            let (size, sender) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!((&buffer[..size], sender), (&reply[..], listen));
        }

        // Fresh physical peers churn the queues while retired reply tasks are reaped.
        for _ in 0..16 {
            candidates.push(UdpSocket::bind(peer(0)).await.unwrap());
            let client = candidates.last().unwrap();
            let source = observe_udp_association(client, listen, &target, b"new").await;
            assert_eq!(
                observe_udp_association(client, listen, &target, b"again").await,
                source
            );
            wait_for_udp_permits(&guard, 2).await;
        }
        stop.cancel();
        relay.await.unwrap().unwrap();
        assert_eq!(guard.active_connections(), 0);
        let _rebound = UdpSocket::bind(listen).await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn udp_wildcard_keeps_one_peers_local_destinations_separate() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let target = UdpSocket::bind(peer(0)).await.unwrap();
        let alternate = UdpSocket::bind(peer(0)).await.unwrap();
        let upstream = SocketAddr::new(
            "198.18.0.1".parse().unwrap(),
            target.local_addr().unwrap().port(),
        );
        let mut config = relay_config(upstream);
        config.capacity = NonZeroUsize::new(2).unwrap();
        let trusted = ["127.0.0.0/8".parse().unwrap()];
        config.proxy = UdpProxyConfig {
            trusted_proxies: Some(trusted.to_vec()),
            send_v2: true,
        };
        let wildcard = SocketAddr::from(([0, 0, 0, 0], 0));
        let (relay, listen) = UdpRelay::bind(wildcard, config).unwrap();
        let stop = CancellationToken::new();
        let relay = tokio::spawn(relay.run(stop.clone()));

        let client = UdpSocket::bind(peer(0)).await.unwrap();
        let locals = [
            SocketAddr::from(([127, 0, 0, 2], listen.port())),
            SocketAddr::from(([127, 0, 0, 3], listen.port())),
        ];
        let mut sources = [peer(0); 2];
        let mut buffer = [0; 128];

        // A trusted LOCAL header carries no claim, so the outgoing header
        // uses the actual client and the local destination of each datagram.
        let no_claim = b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0open";
        for (local, source) in locals.into_iter().zip(&mut sources) {
            client.send_to(no_claim, local).await.unwrap();
            let (len, sender) = target.recv_from(&mut buffer).await.unwrap();
            *source = sender;
            assert_eq!(
                unwrap_udp_ppv2_endpoints(&buffer[..len], sender, &trusted).unwrap(),
                (Some((client.local_addr().unwrap(), local)), &b"open"[..])
            );
        }
        assert_ne!(sources[0], sources[1]);

        for (local, source) in locals.into_iter().zip(sources) {
            client.send_to(no_claim, local).await.unwrap();
            let (len, sender) = target.recv_from(&mut buffer).await.unwrap();
            assert_eq!(sender, source);
            assert_eq!(&buffer[..len], b"open");
            // Forged alternate-source replies are dropped by the connected
            // upstream; only the target's reply is forwarded.
            alternate.send_to(b"alternate", source).await.unwrap();
            assert!(
                timeout(Duration::from_millis(150), client.recv(&mut [0; 128]))
                    .await
                    .is_err()
            );
            target.send_to(b"alternate", source).await.unwrap();
            let (len, reply_source) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!((&buffer[..len], reply_source), (&b"alternate"[..], local));
        }
        stop.cancel();
        relay.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
