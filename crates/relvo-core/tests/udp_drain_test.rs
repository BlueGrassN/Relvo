use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use relvo_core::guard::GuardModule;
use relvo_core::sockopt::SocketOptions;
use relvo_core::udp::{UdpProxyConfig, UdpRelay, UdpRelayConfig};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

fn loopback(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

fn fixture_target(port: u16) -> SocketAddr {
    ([198, 18, 0, 1], port).into()
}

fn config(port: u16, workers: usize, idle: u64) -> UdpRelayConfig {
    UdpRelayConfig {
        target: fixture_target(port),
        workers: NonZeroUsize::new(workers).unwrap(),
        capacity: NonZeroUsize::new(16).unwrap(),
        idle: NonZeroU64::new(idle).unwrap(),
        guard: Arc::new(GuardModule::default()),
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: Some(loopback(0).ip()),
        listener_options: SocketOptions::default(),
    }
}

#[tokio::test]
async fn retire_wakes_an_empty_listener_even_with_an_unrelated_permit() {
    let config = config(1234, 1, 60);
    let _other = config.guard.try_acquire_ip(loopback(0).ip()).unwrap();
    let (relay, listen) = UdpRelay::bind(loopback(0), config).unwrap();
    let retire = CancellationToken::new();
    let serving = relay.run_with_drain(CancellationToken::new(), retire.clone());
    tokio::pin!(serving);
    tokio::select! {
        biased;
        result = &mut serving => panic!("listener exited before retirement: {result:?}"),
        () = tokio::task::yield_now() => {}
    }
    retire.cancel();
    timeout(Duration::from_millis(500), serving)
        .await
        .unwrap()
        .unwrap();
    let _rebound = UdpSocket::bind(listen).await.unwrap();
}

#[tokio::test]
async fn stop_closes_a_listener_without_requesting_retirement() {
    let (relay, listen) = UdpRelay::bind(loopback(0), config(1234, 1, 60)).unwrap();
    let stop = CancellationToken::new();
    let retire = CancellationToken::new();
    let task = tokio::spawn(relay.run_with_drain(stop.clone(), retire.clone()));
    tokio::task::yield_now().await;
    stop.cancel();
    timeout(Duration::from_millis(500), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!retire.is_cancelled());
    let _rebound = UdpSocket::bind(listen).await.unwrap();
}

#[tokio::test]
async fn already_retired_at_start_releases_every_queue() {
    let workers = if cfg!(target_os = "linux") { 4 } else { 1 };
    let (relay, listen) = UdpRelay::bind(loopback(0), config(1234, workers, 60)).unwrap();
    let retire = CancellationToken::new();
    retire.cancel();
    timeout(
        Duration::from_millis(500),
        relay.run_with_drain(CancellationToken::new(), retire),
    )
    .await
    .unwrap()
    .unwrap();
    let _rebound = UdpSocket::bind(listen).await.unwrap();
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
async fn drain_deadline_releases_a_busy_session_and_the_port() {
    use tokio::time::Instant;

    assert_namespace_fixture();
    timeout(Duration::from_secs(5), async {
        let backend = UdpSocket::bind(loopback(0)).await.unwrap();
        let guard = Arc::new(GuardModule::default());
        let config = UdpRelayConfig {
            target: fixture_target(backend.local_addr().unwrap().port()),
            workers: NonZeroUsize::MIN,
            capacity: NonZeroUsize::new(16).unwrap(),
            idle: NonZeroU64::new(60).unwrap(),
            guard: guard.clone(),
            proxy: UdpProxyConfig::default(),
            allow_private_lan: true,
            egress_bind_ip: None,
            listener_options: SocketOptions::default(),
        };
        let (relay, listen) = UdpRelay::bind(loopback(0), config).unwrap();
        let relay = relay.with_drain_timeout(Duration::from_millis(300));
        let retire = CancellationToken::new();
        let task = tokio::spawn(relay.run_with_drain(CancellationToken::new(), retire.clone()));
        let client = UdpSocket::bind(loopback(0)).await.unwrap();
        client.send_to(b"open", listen).await.unwrap();
        let mut buffer = [0; 64];
        let (len, source) = backend.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], b"open");
        assert_eq!(guard.active_connections(), 1);

        retire.cancel();
        // Keep the session busy well past the 300 ms drain deadline; the
        // listener must still exit (releasing the permit and the port)
        // instead of draining until the 60 s idle expiry.
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until && !task.is_finished() {
            client.send_to(b"ping", listen).await.unwrap();
            match timeout(Duration::from_millis(300), backend.recv_from(&mut buffer)).await {
                Ok(Ok((len, sender))) => {
                    assert_eq!(&buffer[..len], b"ping");
                    assert_eq!(sender, source);
                    backend.send_to(b"pong", source).await.unwrap();
                    let _ =
                        timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
                }
                _ if task.is_finished() => break,
                other => panic!("backend did not receive ping: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(guard.active_connections(), 0);
        let _rebound = UdpSocket::bind(listen).await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
mod isolated {
    use relvo_core::peek::PeekPolicy;
    use relvo_core::udp::UdpRouteConfig;
    use tokio::time::{Instant, interval};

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

    fn bound_queues(port: u16) -> usize {
        let address = format!("{:08X}:{port:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
        std::fs::read_to_string("/proc/self/net/udp")
            .unwrap()
            .lines()
            .filter(|line| line.split_whitespace().nth(1) == Some(address.as_str()))
            .count()
    }

    async fn socket() -> UdpSocket {
        UdpSocket::bind(loopback(0)).await.unwrap()
    }

    async fn receive(socket: &UdpSocket, payload: &[u8]) -> SocketAddr {
        let mut buffer = [0; 128];
        let (len, sender) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], payload);
        sender
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
    async fn old_generation_keeps_its_queue_and_full_cone_replies_until_idle() {
        assert_namespace_fixture();
        timeout(Duration::from_secs(8), async {
            let (target, alternate) = (socket().await, socket().await);
            let peer = socket().await;
            let workers = 4;
            let idle = Duration::from_secs(1);
            let config = config(target.local_addr().unwrap().port(), workers, idle.as_secs());
            let old_guard = config.guard.clone();
            let (relay, listen) = UdpRelay::bind(loopback(0), config).unwrap();
            let routes = relay.reload_handle();
            let retire = CancellationToken::new();
            let task = tokio::spawn(relay.run_with_drain(CancellationToken::new(), retire.clone()));
            peer.send_to(b"request", listen).await.unwrap();
            let source = receive(&target, b"request").await;
            let new_guard = Arc::new(GuardModule::default());
            // Publish the next generation with the *same* target and egress
            // (only the guard module differs): under session route-version
            // rechecking the live session migrates its permit to the new
            // guard on its next packet instead of being evicted, while
            // replies keep flowing over the existing upstream association.
            routes
                .publish(UdpRouteConfig {
                    target: fixture_target(target.local_addr().unwrap().port()),
                    guard: new_guard.clone(),
                    proxy: UdpProxyConfig::default(),
                    allow_private_lan: true,
                    egress_bind_ip: Some(loopback(0).ip()),
                    peek: PeekPolicy::default(),
                    rate_buckets: None,
                    metrics: None,
                    idle_override: None,
                    version: 1,
                })
                .unwrap();

            retire.cancel();
            target.send_to(b"pending reply", source).await.unwrap();
            assert_eq!(receive(&peer, b"pending reply").await, listen);
            let fresh = socket().await;
            fresh.send_to(b"new peer", listen).await.unwrap();
            assert!(
                timeout(Duration::from_millis(150), target.recv(&mut [0]))
                    .await
                    .is_err()
            );
            assert_eq!(new_guard.active_connections(), 0);

            // Sustain this old association using only replies for longer than its
            // idle window plus one coarse clock tick. Three worker queues are empty.
            let until = Instant::now() + idle + Duration::from_millis(1250);
            let mut replies = interval(Duration::from_millis(250));
            while Instant::now() < until {
                replies.tick().await;
                // Only replies from the connected target refresh the idle
                // clock; keep-alive must therefore come from `target`.
                target.send_to(b"another reply", source).await.unwrap();
                assert_eq!(receive(&peer, b"another reply").await, listen);
            }
            // A forged alternate-source reply does not reach the client.
            alternate.send_to(b"forged reply", source).await.unwrap();
            assert!(
                timeout(Duration::from_millis(150), peer.recv(&mut [0; 32]))
                    .await
                    .is_err()
            );
            assert_eq!(bound_queues(listen.port()), workers);
            assert_eq!(old_guard.active_connections(), 1);
            let last_activity = Instant::now();
            peer.send_to(b"finish", listen).await.unwrap();
            assert_eq!(receive(&target, b"finish").await, source);
            timeout(idle + Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(last_activity.elapsed() >= idle);
            assert_eq!(old_guard.active_connections(), 0);
            assert_eq!(new_guard.active_connections(), 0);
            let _rebound = UdpSocket::bind(listen).await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
    async fn stop_joins_active_replies_before_and_during_retirement() {
        assert_namespace_fixture();
        timeout(Duration::from_secs(5), async {
            for draining in [false, true] {
                let (target, peer) = (socket().await, socket().await);
                let workers = if draining { 1 } else { 2 };
                let config = config(target.local_addr().unwrap().port(), workers, 60);
                let guard = config.guard.clone();
                let (relay, listen) = UdpRelay::bind(loopback(0), config).unwrap();
                let stop = CancellationToken::new();
                let retire = CancellationToken::new();
                let task = tokio::spawn(relay.run_with_drain(stop.clone(), retire.clone()));
                peer.send_to(b"open", listen).await.unwrap();
                let source = receive(&target, b"open").await;
                if draining {
                    retire.cancel();
                    // The single receive queue must pass the fresh packet before
                    // reaching the established one; only the latter may be forwarded.
                    let fresh = socket().await;
                    fresh.send_to(b"reject", listen).await.unwrap();
                    peer.send_to(b"draining", listen).await.unwrap();
                    assert_eq!(receive(&target, b"draining").await, source);
                }
                assert_eq!(guard.active_connections(), 1);
                stop.cancel();
                timeout(Duration::from_millis(500), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(guard.active_connections(), 0);
                let _rebound = UdpSocket::bind(listen).await.unwrap();
            }
        })
        .await
        .unwrap();
    }
}
