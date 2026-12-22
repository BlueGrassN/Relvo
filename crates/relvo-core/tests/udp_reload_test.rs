use std::io;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

use relvo_core::guard::GuardModule;
use relvo_core::peek::PeekPolicy;
use relvo_core::sockopt::SocketOptions;
use relvo_core::udp::{UdpProxyConfig, UdpRelay, UdpRelayConfig, UdpRouteConfig};

fn loopback(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

fn fixture_target(port: u16) -> SocketAddr {
    ([198, 18, 0, 1], port).into()
}

fn route(target: SocketAddr) -> UdpRouteConfig {
    UdpRouteConfig {
        target,
        guard: Arc::new(GuardModule::default()),
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: Some(loopback(0).ip()),
        peek: PeekPolicy::default(),
        rate_buckets: None,
        metrics: None,
        idle_override: None,
        version: 1,
    }
}

fn bind(route: UdpRouteConfig) -> (UdpRelay, SocketAddr) {
    UdpRelay::bind(
        loopback(0),
        UdpRelayConfig {
            workers: NonZeroUsize::MIN,
            capacity: NonZeroUsize::new(8).unwrap(),
            idle: NonZeroU64::new(30).unwrap(),
            listener_options: SocketOptions::default(),
            target: route.target,
            guard: route.guard,
            proxy: route.proxy,
            allow_private_lan: route.allow_private_lan,
            egress_bind_ip: route.egress_bind_ip,
        },
    )
    .unwrap()
}

#[test]
fn cloned_handle_replaces_route_while_listener_stays_bound() {
    let first = route(fixture_target(1234));
    let first_guard = Arc::downgrade(&first.guard);
    let (relay, listen) = bind(first);
    let handle = relay.reload_handle();
    let second = route(fixture_target(4321));
    let second_guard = Arc::downgrade(&second.guard);
    handle.clone().publish(second).unwrap();
    assert!(first_guard.upgrade().is_none());
    assert!(second_guard.upgrade().is_some());
    assert_eq!(
        std::net::UdpSocket::bind(listen).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    drop(relay);
    let _rebound = std::net::UdpSocket::bind(listen).unwrap();
}

#[test]
fn invalid_endpoint_or_bind_family_keeps_last_publication() {
    let (relay, _) = bind(route(fixture_target(1234)));
    let handle = relay.reload_handle();
    let good = route(fixture_target(4321));
    let good_guard = Arc::downgrade(&good.guard);
    handle.publish(good).unwrap();
    for target in [
        loopback(1234),
        "[::ffff:127.0.0.1]:1234".parse().unwrap(),
        fixture_target(25),
        fixture_target(0),
    ] {
        let mut invalid = route(target);
        invalid.allow_private_lan = true;
        assert_eq!(
            handle.publish(invalid).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(good_guard.upgrade().is_some());
    }
    let mut invalid = route(fixture_target(4321));
    invalid.egress_bind_ip = Some("::1".parse().unwrap());
    assert_eq!(
        handle.publish(invalid).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(good_guard.upgrade().is_some());
    // An IPv4-mapped egress address canonicalizes to IPv4 and therefore
    // matches the IPv4 fixture target instead of failing the family check.
    let mut mapped = route(fixture_target(4321));
    mapped.egress_bind_ip = Some("::ffff:127.0.0.1".parse().unwrap());
    handle.publish(mapped).unwrap();
}

#[cfg(target_os = "linux")]
mod isolated {
    use std::time::Duration;

    use relvo_core::guard::SourceIpPolicy;
    use relvo_core::metrics::{RuleMetrics, TrafficDeltaSnapshot};
    use relvo_transport::proxy_proto::wrap_udp_ppv2;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    use super::*;

    fn assert_namespace_fixture() {
        let expected = std::env::var_os("RELVO_TEST_NETNS").expect("namespace launcher required");
        let actual = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_eq!(actual.as_os_str(), expected.as_os_str());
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

    async fn socket() -> UdpSocket {
        UdpSocket::bind(loopback(0)).await.unwrap()
    }

    async fn receive(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
        let mut buffer = [0; 256];
        let (size, from) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..size], expected);
        from
    }

    async fn assert_quiet(socket: &UdpSocket) {
        assert!(
            timeout(Duration::from_millis(150), socket.recv(&mut [0]))
                .await
                .is_err()
        );
    }

    fn check_traffic(metrics: &RuleMetrics, up: u64, down: u64) {
        let delta = metrics.drain_delta();
        assert_eq!((delta.raw_in, delta.raw_out), (up, down));
        assert_eq!((delta.wire_rx, delta.wire_tx), (up + down, up + down));
        assert_eq!(
            metrics.drain_delta(),
            TrafficDeltaSnapshot::default(),
            "counted twice"
        );
    }

    #[tokio::test]
    #[ignore = "requires the isolated udp loopback namespace"]
    async fn retire_deadline_interrupts_paced_upload_and_releases_permit() {
        assert_namespace_fixture();
        timeout(Duration::from_secs(3), async {
            let target = socket().await;
            let client = socket().await;
            let metrics = Arc::new(RuleMetrics::default());
            let mut policy = route(fixture_target(target.local_addr().unwrap().port()));
            let guard = policy.guard.clone();
            let buckets = Arc::new(relvo_core::tcp::pacing::RateBuckets::new(1, 0, 1));
            buckets.upload.acquire(buckets.upload.burst_bytes()).await;
            policy.rate_buckets = Some(buckets);
            policy.metrics = Some(metrics.clone());
            let (relay, listen) = bind(policy.clone());
            let relay = relay.with_drain_timeout(Duration::from_millis(40));
            relay.reload_handle().publish(policy).unwrap();
            let stop = CancellationToken::new();
            let retire = CancellationToken::new();
            let task = tokio::spawn(relay.run_with_drain(stop.clone(), retire.clone()));

            client.send_to(&[9; 64], listen).await.unwrap();
            while guard.active_connections() == 0 {
                tokio::task::yield_now().await;
            }
            retire.cancel();
            task.await.unwrap().unwrap();
            assert!(stop.is_cancelled());
            assert_eq!(guard.active_connections(), 0);
            assert_quiet(&target).await;
            check_traffic(&metrics, 0, 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires the isolated udp loopback namespace"]
    async fn direct_payload_is_counted_once_across_zero_length_reload_and_retire() {
        assert_namespace_fixture();
        timeout(Duration::from_secs(5), async {
            let target = socket().await;
            let client = socket().await;
            let old = Arc::new(RuleMetrics::default());
            let new = Arc::new(RuleMetrics::default());
            let mut policy = route(fixture_target(target.local_addr().unwrap().port()));
            policy.metrics = Some(old.clone());
            let (relay, listen) = bind(policy.clone());
            let routes = relay.reload_handle();
            routes.publish(policy.clone()).unwrap();
            let stop = CancellationToken::new();
            let retire = CancellationToken::new();
            let task = tokio::spawn(relay.run_with_drain(stop.clone(), retire.clone()));

            client.send_to(b"one", listen).await.unwrap();
            let peer = receive(&target, b"one").await;
            check_traffic(&old, 3, 0);
            target.send_to(b"reply", peer).await.unwrap();
            assert_eq!(receive(&client, b"reply").await, listen);
            check_traffic(&old, 0, 5);

            client.send_to(b"", listen).await.unwrap();
            assert_eq!(receive(&target, b"").await, peer);
            target.send_to(b"", peer).await.unwrap();
            assert_eq!(receive(&client, b"").await, listen);
            check_traffic(&old, 0, 0);

            // Switching both accounting owner and pacing exercises the
            // metered reply path on the very same connected upstream socket.
            policy.metrics = Some(new.clone());
            policy.rate_buckets = Some(Arc::new(relvo_core::tcp::pacing::RateBuckets::new(
                1_000_000, 1_000_000, 32_768,
            )));
            routes.publish(policy).unwrap();
            client.send_to(b"new!", listen).await.unwrap();
            assert_eq!(receive(&target, b"new!").await, peer);
            target.send_to(b"second", peer).await.unwrap();
            assert_eq!(receive(&client, b"second").await, listen);
            check_traffic(&new, 4, 6);
            check_traffic(&old, 0, 0);
            retire.cancel();
            let rejected = socket().await;
            rejected.send_to(b"not admitted", listen).await.unwrap();
            assert_quiet(&target).await;
            client.send_to(b"drain", listen).await.unwrap();
            assert_eq!(receive(&target, b"drain").await, peer);
            target.send_to(b"done", peer).await.unwrap();
            assert_eq!(receive(&client, b"done").await, listen);
            stop.cancel();
            task.await.unwrap().unwrap();
            check_traffic(&new, 5, 4);
            check_traffic(&old, 0, 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
    async fn existing_session_is_evicted_on_target_change_new_session_uses_new_route() {
        assert_namespace_fixture();
        timeout(Duration::from_secs(5), async {
            let (target_a, target_b, forbidden) = (socket().await, socket().await, socket().await);
            let (a, b) = (socket().await, socket().await);
            let mut first = route(fixture_target(target_a.local_addr().unwrap().port()));
            let guard_a = first.guard.clone();
            let metrics = Arc::new(RuleMetrics::default());
            first.metrics = Some(metrics.clone());
            let (relay, listen) = bind(first.clone());
            let handle = relay.reload_handle();
            handle.publish(first).unwrap();
            let stop = CancellationToken::new();
            let task = tokio::spawn(relay.run(stop.clone()));

            a.send_to(b"open A", listen).await.unwrap();
            let source_a = receive(&target_a, b"open A").await;
            assert_eq!(guard_a.active_connections(), 1);
            check_traffic(&metrics, 6, 0);

            assert_eq!(metrics.active_udp_sessions.load(), 1);
            let mut second = route(fixture_target(target_b.local_addr().unwrap().port()));
            second.metrics = Some(metrics.clone());
            second.proxy = UdpProxyConfig {
                trusted_proxies: Some(vec!["127.0.0.1/32".parse().unwrap()]),
                send_v2: true,
            };
            second.guard = Arc::new(GuardModule::new(
                SourceIpPolicy::parse(&["127.0.0.2"], &[]).unwrap(),
                None,
            ));
            let guard_b = second.guard.clone();
            handle.publish(second).unwrap();
            let invalid = route(forbidden.local_addr().unwrap());
            assert_eq!(
                handle.publish(invalid).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );

            // The route target changed (and the upstream proxy mode with
            // it), so A's next packet rechecks the newer version, evicts
            // A's session and is dropped instead of reaching target A over
            // the pinned old route. Its permit is released synchronously.
            let prior = wrap_udp_ppv2(a.local_addr().unwrap(), listen, b"still A").unwrap();
            a.send_to(&prior, listen).await.unwrap();
            while guard_a.active_connections() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let denied = wrap_udp_ppv2(b.local_addr().unwrap(), listen, b"denied").unwrap();
            b.send_to(b"missing header", listen).await.unwrap();
            b.send_to(&denied, listen).await.unwrap();
            tokio::join!(
                assert_quiet(&target_a),
                assert_quiet(&target_b),
                assert_quiet(&forbidden)
            );
            assert_eq!(guard_b.active_connections(), 0);
            assert_eq!(metrics.active_udp_sessions.load(), 0);

            let claimed = ([127, 0, 0, 2], 3210).into();
            let allowed = wrap_udp_ppv2(claimed, listen, b"open B").unwrap();
            b.send_to(&allowed, listen).await.unwrap();
            let source_b = receive(&target_b, &allowed).await;
            // Linux may immediately reuse a closed UDP socket's local port.
            // A delayed reply from the evicted target must reach neither
            // client, even when the next upstream has the same address.
            target_a.send_to(b"late A", source_a).await.unwrap();
            tokio::join!(assert_quiet(&a), assert_quiet(&b));
            // Trusted-proxy mode decodes PPv2 on every packet, so follow-up
            // datagrams must carry a fresh header for the claimed client.
            let still_b = wrap_udp_ppv2(claimed, listen, b"still B").unwrap();
            b.send_to(&still_b, listen).await.unwrap();
            assert_eq!(receive(&target_b, b"still B").await, source_b);
            assert_eq!(guard_b.active_connections(), 1);
            assert_eq!(metrics.active_udp_sessions.load(), 1);
            assert_eq!(guard_a.active_connections(), 0);

            target_b.send_to(b"reply B", source_b).await.unwrap();
            assert_eq!(receive(&b, b"reply B").await, listen);
            // PPv2 headers, the evicted session trigger and denied peers
            // must never be billed as forwarded payload.
            check_traffic(&metrics, 6 + 7, 7);
            stop.cancel();
            task.await.unwrap().unwrap();
            assert_eq!(metrics.active_udp_sessions.load(), 0);
            assert_eq!(guard_a.active_connections(), 0);
            assert_eq!(guard_b.active_connections(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires the isolated udp loopback namespace"]
    async fn gauges_follow_live_peers_through_reuse_migration_and_idle_drain() {
        assert_namespace_fixture();
        timeout(Duration::from_secs(6), async {
            let backend = socket().await;
            let (a, b) = (socket().await, socket().await);
            let old = Arc::new(RuleMetrics::default());
            let next = Arc::new(RuleMetrics::default());
            let mut policy = route(fixture_target(backend.local_addr().unwrap().port()));
            policy.metrics = Some(old.clone());
            policy.idle_override = Some(Duration::from_secs(1));
            let (relay, listen) = bind(policy.clone());
            let routes = relay.reload_handle();
            routes.publish(policy.clone()).unwrap();
            let retire = CancellationToken::new();
            let task = tokio::spawn(relay.run_with_drain(CancellationToken::new(), retire.clone()));

            a.send_to(b"one", listen).await.unwrap();
            let upstream = receive(&backend, b"one").await;
            b.send_to(b"two", listen).await.unwrap();
            let second = receive(&backend, b"two").await;
            assert_ne!(upstream, second);
            assert_eq!(old.active_udp_sessions.load(), 2);
            assert_eq!(old.drain_delta().active_conns, 0);
            routes.publish(policy.clone()).unwrap();
            a.send_to(b"reuse", listen).await.unwrap();
            assert_eq!(receive(&backend, b"reuse").await, upstream);
            assert_eq!(old.active_udp_sessions.load(), 2);

            // A new metrics owner is adopted only on a session's next packet.
            policy.metrics = Some(next.clone());
            routes.publish(policy).unwrap();
            a.send_to(b"move", listen).await.unwrap();
            assert_eq!(receive(&backend, b"move").await, upstream);
            assert_eq!(old.active_udp_sessions.load(), 1);
            assert_eq!(next.active_udp_sessions.load(), 1);

            retire.cancel();
            a.send_to(b"drain", listen).await.unwrap();
            assert_eq!(receive(&backend, b"drain").await, upstream);
            assert_eq!(next.active_udp_sessions.load(), 1);
            task.await.unwrap().unwrap();
            assert_eq!(old.active_udp_sessions.load(), 0);
            assert_eq!(next.active_udp_sessions.load(), 0);
        })
        .await
        .unwrap();
    }
}
