//! All cases use the Linux network namespace from scripts/test-loopback-netns.sh.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use relvo_core::guard::{GuardModule, SourceIpPolicy};
use relvo_core::peek::PeekPolicy;
use relvo_core::sockopt::SocketOptions;
use relvo_core::udp::{UdpProxyConfig, UdpRelay, UdpRelayConfig, UdpRouteConfig};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const DEADLINE: Duration = Duration::from_secs(3);

fn loopback(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

/// Loopback backends are SSRF-blocked as relay targets even with
/// `allow_private_lan` (loopback is unconditional in `is_ssrf_forbidden_ip`),
/// so forwarding tests target the netns fixture address instead: inside
/// `scripts/test-loopback-netns.sh` 198.18.0.1 DNATs to 127.0.0.1 with the
/// backend port preserved.
fn fixture_target(backend: SocketAddr) -> SocketAddr {
    ([198, 18, 0, 1], backend.port()).into()
}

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

fn config(target: SocketAddr, guard: Arc<GuardModule>, capacity: usize) -> UdpRelayConfig {
    UdpRelayConfig {
        target: fixture_target(target),
        workers: NonZeroUsize::MIN,
        capacity: NonZeroUsize::new(capacity).unwrap(),
        idle: NonZeroU64::new(60).unwrap(),
        guard,
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: None,
        listener_options: SocketOptions::default(),
    }
}

async fn recv_payload(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 256];
    let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
    (buffer[..len].to_vec(), from)
}

async fn socket() -> UdpSocket {
    UdpSocket::bind(loopback(0)).await.unwrap()
}

async fn wait_for_guard(guard: &GuardModule, expected: u32) {
    while guard.active_connections() != expected {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn route(target: SocketAddr, guard: Arc<GuardModule>, allow_private_lan: bool) -> UdpRouteConfig {
    UdpRouteConfig {
        target,
        guard,
        proxy: UdpProxyConfig::default(),
        allow_private_lan,
        egress_bind_ip: None,
        peek: PeekPolicy::default(),
        rate_buckets: None,
        metrics: None,
        idle_override: None,
        version: 1,
    }
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn forged_reply_from_alternate_source_is_never_forwarded() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let backend = socket().await;
        let alternate = socket().await;
        let (relay, listen) = UdpRelay::bind(
            loopback(0),
            config(
                fixture_target(backend.local_addr().unwrap()),
                Arc::new(GuardModule::default()),
                16,
            ),
        )
        .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let client = socket().await;

        client.send_to(b"ping", listen).await.unwrap();
        let (payload, upstream) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"ping");

        // The direct upstream is connect()ed to the backend, so a forged
        // datagram from another source never reaches the client.
        alternate.send_to(b"forged", upstream).await.unwrap();
        assert!(
            timeout(Duration::from_millis(200), client.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );

        backend.send_to(b"legit", upstream).await.unwrap();
        let (payload, _) = recv_payload(&client).await;
        assert_eq!(&payload[..], b"legit");

        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn full_capacity_evicts_oldest_before_acquiring_a_fresh_permit() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let backend = socket().await;
        let guard = Arc::new(GuardModule::new(
            SourceIpPolicy::default(),
            Some(NonZeroU32::MIN),
        ));
        let (relay, listen) = UdpRelay::bind(
            loopback(0),
            config(
                fixture_target(backend.local_addr().unwrap()),
                guard.clone(),
                1,
            ),
        )
        .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let a = socket().await;
        let b = socket().await;

        a.send_to(b"a1", listen).await.unwrap();
        let (payload, source_a) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"a1");
        assert_eq!(guard.active_connections(), 1);

        // Capacity and guard budget are both exhausted by `a`. Opening `b`
        // must evict `a` and release its permit synchronously first.
        b.send_to(b"b1", listen).await.unwrap();
        let (payload, source_b) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"b1");
        assert_ne!(source_a, source_b);
        assert_eq!(guard.active_connections(), 1);

        backend.send_to(b"for-b", source_b).await.unwrap();
        let (payload, _) = recv_payload(&b).await;
        assert_eq!(&payload[..], b"for-b");

        stop.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(guard.active_connections(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn peek_policy_blocks_dht_first_packet_without_opening_a_session() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let backend = socket().await;
        let guard = Arc::new(GuardModule::default());
        let target = fixture_target(backend.local_addr().unwrap());
        let (relay, listen) =
            UdpRelay::bind(loopback(0), config(target, guard.clone(), 16)).unwrap();
        relay
            .reload_handle()
            .publish(UdpRouteConfig {
                target,
                guard: guard.clone(),
                proxy: UdpProxyConfig::default(),
                allow_private_lan: true,
                egress_bind_ip: None,
                peek: PeekPolicy {
                    block_bt: true,
                    ..Default::default()
                },
                rate_buckets: None,
                metrics: None,
                idle_override: None,
                version: 1,
            })
            .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let client = socket().await;

        // A compliant BEP 5 query: dictionary keys sort `a` before `q`.
        let mut dht = b"d1:ad2:id20:".to_vec();
        dht.extend_from_slice(&[b'x'; 20]);
        dht.extend_from_slice(b"e1:q9:find_node1:r20:");
        dht.extend_from_slice(&[b'y'; 20]);
        dht.push(b'e');
        client.send_to(&dht, listen).await.unwrap();
        assert!(
            timeout(Duration::from_millis(200), backend.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        assert_eq!(guard.active_connections(), 0);

        client.send_to(b"hello", listen).await.unwrap();
        let (payload, _) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"hello");
        assert_eq!(guard.active_connections(), 1);

        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn ipv4_mapped_egress_ip_is_canonicalized_for_ipv4_target() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let backend = socket().await;
        let guard = Arc::new(GuardModule::default());
        let target = fixture_target(backend.local_addr().unwrap());
        let (relay, listen) =
            UdpRelay::bind(loopback(0), config(target, guard.clone(), 16)).unwrap();
        relay
            .reload_handle()
            .publish(UdpRouteConfig {
                target,
                guard: guard.clone(),
                proxy: UdpProxyConfig::default(),
                allow_private_lan: true,
                egress_bind_ip: Some("::ffff:127.0.0.1".parse().unwrap()),
                peek: PeekPolicy::default(),
                rate_buckets: None,
                metrics: None,
                idle_override: None,
                version: 1,
            })
            .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let client = socket().await;

        client.send_to(b"via mapped egress", listen).await.unwrap();
        let (payload, _) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"via mapped egress");

        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn hot_update_banning_source_ip_evicts_live_session() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let backend = socket().await;
        let target = fixture_target(backend.local_addr().unwrap());
        let guard_a = Arc::new(GuardModule::default());
        let (relay, listen) =
            UdpRelay::bind(loopback(0), config(target, guard_a.clone(), 16)).unwrap();
        let handle = relay.reload_handle();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let client = socket().await;

        client.send_to(b"open", listen).await.unwrap();
        let (payload, source_a) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"open");
        assert_eq!(guard_a.active_connections(), 1);

        // Hot update: same target, but the new guard denies loopback sources.
        let guard_b = Arc::new(GuardModule::new(
            SourceIpPolicy::parse(&[], &["127.0.0.0/8"]).unwrap(),
            None,
        ));
        handle
            .publish(route(target, guard_b.clone(), true))
            .unwrap();

        // The next packet rechecks the session version, evicts it and is
        // dropped instead of reaching the backend over the old route.
        client.send_to(b"evicted", listen).await.unwrap();
        wait_for_guard(&guard_a, 0).await;
        assert!(
            timeout(Duration::from_millis(200), backend.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        assert_eq!(guard_b.active_connections(), 0);

        // A fresh packet now follows the new policy: still denied, no session.
        client.send_to(b"retry", listen).await.unwrap();
        assert!(
            timeout(Duration::from_millis(200), backend.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        assert_eq!(guard_b.active_connections(), 0);

        // An allowing route again: the next packet opens a fresh session
        // on a new upstream socket and replies flow.
        let guard_c = Arc::new(GuardModule::default());
        handle
            .publish(route(target, guard_c.clone(), true))
            .unwrap();
        client.send_to(b"reopen", listen).await.unwrap();
        let (payload, source_c) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"reopen");
        assert_ne!(source_c, source_a);
        assert_eq!(guard_c.active_connections(), 1);
        backend.send_to(b"reply", source_c).await.unwrap();
        let (payload, _) = recv_payload(&client).await;
        assert_eq!(&payload[..], b"reply");

        stop.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(guard_c.active_connections(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn hot_update_tightening_allow_private_lan_evicts_live_session() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let backend = socket().await;
        let target = fixture_target(backend.local_addr().unwrap());
        let guard = Arc::new(GuardModule::default());
        let (relay, listen) =
            UdpRelay::bind(loopback(0), config(target, guard.clone(), 16)).unwrap();
        let handle = relay.reload_handle();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let client = socket().await;

        client.send_to(b"open", listen).await.unwrap();
        let (payload, source) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"open");

        // Tightening `allow_private_lan` while keeping the loopback target
        // is rejected at publication: the previous route stays live and
        // the session keeps forwarding under it (fail-closed publish).
        assert_eq!(
            handle
                .publish(route(target, guard.clone(), false))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        client.send_to(b"still-open", listen).await.unwrap();
        let (payload, still_source) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"still-open");
        assert_eq!(still_source, source);

        // A tightened route that is itself valid (public target) does
        // publish; the live session's next packet then hits the target
        // change under the tightened policy and is evicted, not forwarded
        // to the old private target.
        let public: SocketAddr = ([93, 184, 216, 34], 1234).into();
        handle.publish(route(public, guard.clone(), false)).unwrap();
        client.send_to(b"after-tighten", listen).await.unwrap();
        wait_for_guard(&guard, 0).await;
        assert!(
            timeout(Duration::from_millis(200), backend.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );

        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn hot_update_same_target_migrates_session_to_new_guard() {
    assert_namespace_fixture();
    timeout(DEADLINE, async {
        let backend = socket().await;
        let target = fixture_target(backend.local_addr().unwrap());
        let guard_a = Arc::new(GuardModule::default());
        let (relay, listen) =
            UdpRelay::bind(loopback(0), config(target, guard_a.clone(), 16)).unwrap();
        let handle = relay.reload_handle();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let client = socket().await;

        client.send_to(b"open", listen).await.unwrap();
        let (payload, source) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"open");

        // Policy-only change (different allowing guard, same target): the
        // session migrates in place — same upstream socket, permit moved.
        let guard_b = Arc::new(GuardModule::default());
        handle
            .publish(route(target, guard_b.clone(), true))
            .unwrap();
        client.send_to(b"continue", listen).await.unwrap();
        let (payload, migrated_source) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"continue");
        assert_eq!(migrated_source, source);
        assert_eq!(guard_a.active_connections(), 0);
        assert_eq!(guard_b.active_connections(), 1);

        backend.send_to(b"reply", source).await.unwrap();
        let (payload, _) = recv_payload(&client).await;
        assert_eq!(&payload[..], b"reply");

        stop.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(guard_b.active_connections(), 0);
    })
    .await
    .unwrap();
}

fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

/// E2E-06: churn far more distinct clients than the session capacity. The
/// lock-free eviction must keep `active_connections() <= capacity`, every
/// client must still get its own correct reply, and the process FD count
/// must not grow unboundedly: evicted upstream sockets are closed, and
/// after shutdown the count returns to the pre-test baseline (slack covers
/// harness sockets the runtime may open lazily).
async fn churn_sequential(
    backend: &UdpSocket,
    guard: &GuardModule,
    listen: SocketAddr,
    relay_baseline: usize,
    capacity: usize,
) {
    let capacity_u32 = u32::try_from(capacity).unwrap();
    // Sequential churn: 24 distinct one-shot clients against capacity 8.
    for round in 0..24usize {
        let client = socket().await;
        let request = format!("c{round}");
        client.send_to(request.as_bytes(), listen).await.unwrap();
        let (payload, source) = recv_payload(backend).await;
        assert_eq!(payload, request.as_bytes(), "round {round}");
        assert!(
            guard.active_connections() <= capacity_u32,
            "guard exceeded capacity at round {round}: {}",
            guard.active_connections()
        );
        backend
            .send_to(format!("r{round}").as_bytes(), source)
            .await
            .unwrap();
        let (payload, _) = recv_payload(&client).await;
        assert_eq!(payload, format!("r{round}").as_bytes(), "round {round}");
    }
    assert!(
        fd_count() <= relay_baseline + capacity + 8,
        "FDs grew during sequential churn: baseline {relay_baseline}, now {}",
        fd_count()
    );
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn churn_beyond_capacity_keeps_fd_count_bounded_and_replies_correct() {
    assert_namespace_fixture();
    timeout(Duration::from_secs(10), async {
        const CAPACITY: usize = 8;
        let baseline = fd_count();
        let backend = socket().await;
        let guard = Arc::new(GuardModule::default());
        let (relay, listen) = UdpRelay::bind(
            loopback(0),
            config(
                fixture_target(backend.local_addr().unwrap()),
                guard.clone(),
                CAPACITY,
            ),
        )
        .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let relay_baseline = fd_count();

        churn_sequential(&backend, &guard, listen, relay_baseline, CAPACITY).await;

        // Held-open churn: 16 client sockets stay alive at once against
        // capacity 8. Sends are interleaved with replies (an instant
        // 16-packet burst may legitimately shed new sessions while an
        // evicted reply task is still being reaped — the FD handoff
        // budget), so every round's reply must arrive while its session
        // is live, and the guard must never exceed capacity.
        let mut clients = Vec::new();
        for round in 0..16usize {
            let client = socket().await;
            let request = format!("b{round}");
            client.send_to(request.as_bytes(), listen).await.unwrap();
            let (payload, source) = recv_payload(&backend).await;
            assert_eq!(payload, request.as_bytes(), "held round {round}");
            assert!(
                guard.active_connections() <= u32::try_from(CAPACITY).unwrap(),
                "guard exceeded capacity during held churn: {}",
                guard.active_connections()
            );
            backend
                .send_to(format!("r{round}").as_bytes(), source)
                .await
                .unwrap();
            let (payload, _) = recv_payload(&client).await;
            assert_eq!(
                payload,
                format!("r{round}").as_bytes(),
                "held round {round}"
            );
            clients.push(client);
        }
        assert!(
            fd_count() <= relay_baseline + 16 + CAPACITY + 8,
            "FDs grew during held churn: baseline {relay_baseline}, now {}",
            fd_count()
        );

        stop.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(guard.active_connections(), 0);
        drop(clients);
        drop(backend);
        assert!(
            fd_count() <= baseline + 6,
            "FDs leaked after shutdown: baseline {baseline}, now {}",
            fd_count()
        );
    })
    .await
    .unwrap();
}
