use super::*;

fn update(id: Uuid, port: u16, proto: Protocol, version: u64) -> Arc<Rule> {
    let mut updated = rule(id, port, proto);
    updated.version = version;
    Arc::new(updated)
}

#[tokio::test]
async fn udp_keys_keep_their_owners_through_a_batch() {
    let first = UdpSocket::bind(local(0)).await.unwrap();
    let second = UdpSocket::bind(local(0)).await.unwrap();
    let a = first.local_addr().unwrap().port();
    let b = second.local_addr().unwrap().port();
    drop((first, second));
    let mut manager = RuleManager::new(runtime());
    let initial_b = update(OTHER, b, Protocol::Udp, 1);
    manager
        .apply(&[update(ID, a, Protocol::Udp, 1), initial_b.clone()])
        .await
        .unwrap();
    let keys: Vec<_> = manager.listeners().copied().collect();
    let takeover = update(LOCAL, a, Protocol::Udp, 1);
    let tcp_only = update(ID, a, Protocol::Tcp, 2);
    let swap_a = update(ID, b, Protocol::Udp, 2);
    let swap_b = update(OTHER, a, Protocol::Udp, 2);
    for desired in [
        vec![takeover.clone()],
        vec![tcp_only.clone(), takeover.clone()],
        vec![takeover.clone(), tcp_only],
        vec![swap_a.clone(), swap_b.clone()],
        vec![swap_b, swap_a],
    ] {
        let error = manager.apply(&desired).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(manager.listeners().copied().collect::<Vec<_>>(), keys);
        assert_eq!(manager.version(ID), Some(1));
        assert_eq!(manager.version(OTHER), Some(1));
        assert_eq!(manager.version(LOCAL), None);
    }
    manager
        .apply(&[update(ID, a, Protocol::Udp, 2), initial_b])
        .await
        .unwrap();
    assert_eq!(manager.version(ID), Some(2));
    manager.apply(&[]).await.unwrap();
    timeout(WAIT, async {
        loop {
            match manager.apply(std::slice::from_ref(&takeover)).await {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => tokio::task::yield_now().await,
                Err(e) => panic!("{e}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(manager.version(LOCAL), Some(1));
    manager.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn only_the_live_owner_can_change_the_route_for_new_udp_peers() {
    use super::isolated::{assert_namespace_fixture, receive, socket, udp_rule};

    assert_namespace_fixture();
    timeout(WAIT, async {
        let (first, second) = (socket().await, socket().await);
        let (peer, fresh) = (socket().await, socket().await);
        let addr = socket().await.local_addr().unwrap();
        let mut manager = RuleManager::new(runtime());
        manager
            .apply(&[Arc::new(udp_rule(addr, 1, &first))])
            .await
            .unwrap();
        peer.send_to(b"open", addr).await.unwrap();
        let upstream = receive(&first, b"open").await;
        let mut candidate = udp_rule(addr, 2, &second);
        candidate.tcp.rule_id = OTHER;
        let err = manager.apply(&[Arc::new(candidate)]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        fresh.send_to(b"same route", addr).await.unwrap();
        receive(&first, b"same route").await;

        manager
            .apply(&[Arc::new(udp_rule(addr, 2, &second))])
            .await
            .unwrap();
        let after = socket().await;
        after.send_to(b"new route", addr).await.unwrap();
        receive(&second, b"new route").await;
        // The existing peer's next packet rechecks the newer route
        // version: the target changed, so its session is evicted and
        // the packet dropped; the following packet opens a fresh
        // session under the new route on a new upstream socket, never
        // reaching the old target over the pinned route.
        peer.send_to(b"pinned", addr).await.unwrap();
        peer.send_to(b"reopened", addr).await.unwrap();
        assert_ne!(receive(&second, b"reopened").await, upstream);
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn force_cutoff_stops_the_owners_last_draining_udp_listener() {
    use super::isolated::{assert_namespace_fixture, receive, socket, udp_rule, wait_rebind};

    assert_namespace_fixture();
    for keep_tcp in [true, false] {
        timeout(Duration::from_secs(8), async {
            let server = listener().await;
            let mut rt = runtime();
            rt.routes
                .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
            rt.udp_idle_secs = NonZeroU64::new(2).unwrap();
            let mut manager = RuleManager::new(rt);
            let (target, peer) = (socket().await, socket().await);
            let addr = socket().await.local_addr().unwrap();
            let mut udp = udp_rule(addr, 1, &target);
            udp.tcp.rule_id = OTHER;
            let guard = udp.guard.clone();
            let witness_port = free().await;
            let witness = tunneled(witness_port, 1);
            manager
                .apply(&[witness.clone(), Arc::new(udp)])
                .await
                .unwrap();
            peer.send_to(b"open", addr).await.unwrap();
            let upstream = receive(&target, b"open").await;
            let mut stream = connect(witness_port, &server, 1).await;

            let tcp_port = free().await;
            let mut desired = vec![witness];
            if keep_tcp {
                desired.push(update(OTHER, tcp_port, Protocol::Tcp, 2));
            }
            manager.apply(&desired).await.unwrap();
            let mut witness_force = tunneled(witness_port, 2);
            Arc::get_mut(&mut witness_force).unwrap().cutoff = CutoffMode::ForceTerminate;
            let mut owner_force = update(OTHER, tcp_port, Protocol::Tcp, 3);
            Arc::get_mut(&mut owner_force).unwrap().cutoff = CutoffMode::ForceTerminate;
            exchange(&mut stream, 9).await;
            exchange(&mut connect(witness_port, &server, 1).await, 10).await;
            target.send_to(b"draining", upstream).await.unwrap();
            assert_eq!(receive(&peer, b"draining").await, addr);
            assert_eq!(guard.active_connections(), 1);

            desired[0] = witness_force.clone();
            manager.apply(&desired).await.unwrap();
            assert_eq!(stream.0.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(manager.version(OTHER), keep_tcp.then_some(2));
            manager.apply(&[witness_force, owner_force]).await.unwrap();
            drop(
                tokio::time::timeout(Duration::from_secs(1), wait_rebind(addr))
                    .await
                    .unwrap(),
            );
            assert_eq!(guard.active_connections(), 0);
            assert_eq!(manager.version(OTHER), Some(3));
            manager.shutdown().await;
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn hard_udp_withdrawal_allows_immediate_reinstall_before_the_next_tick() {
    use std::collections::HashSet;

    let reservation = UdpSocket::bind(local(0)).await.unwrap();
    let port = reservation.local_addr().unwrap().port();
    let mut manager = RuleManager::new(runtime());
    let routes = HashMap::new();
    let force = HashSet::from([ID]);
    let keep = HashSet::new();
    drop(reservation);
    // Two consecutive verified publications can arrive in the same poll.
    // A forced withdrawal must finish releasing the listener before it returns.
    for version in 1..=3 {
        let desired = update(ID, port, Protocol::Udp, version);
        let failures = manager
            .apply_verified_view(&[desired], &routes, &force)
            .await;
        assert!(failures.is_empty(), "version {version}: {failures:?}");
        assert_eq!(manager.version(ID), Some(version));
        assert!(
            manager
                .apply_verified_view(&[], &routes, &force)
                .await
                .is_empty()
        );
    }
    let external = UdpSocket::bind(local(port)).await.unwrap();
    let desired = update(ID, port, Protocol::Udp, 4);
    let failures = manager
        .apply_verified_view(&[desired], &routes, &keep)
        .await;
    assert_eq!(failures[&ID].kind(), io::ErrorKind::AddrInUse);
    assert_eq!(external.local_addr().unwrap().port(), port);
    assert!(manager.listeners().next().is_none());
    manager.shutdown().await;
}

// Reach the ownership check with a valid mux plan. Rejected plans never dial.
struct PlanOnlyTls;

#[async_trait::async_trait]
impl TransportFactory for PlanOnlyTls {
    fn scheme(&self) -> &'static str {
        "tls"
    }

    async fn connect(&self, _: &TunnelEndpoint) -> Result<Arc<dyn TunnelSession>, TransportError> {
        unreachable!()
    }

    async fn listen(&self, _: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        unreachable!()
    }
}

#[tokio::test]
async fn draining_direct_udp_rejects_ineligible_mux_takeovers() {
    use std::collections::HashSet;

    let keep = HashSet::new();
    let direct = HashMap::new();
    for (id, ip, forced, verified) in [
        (ID, Ipv4Addr::LOCALHOST, false, true),
        (OTHER, Ipv4Addr::LOCALHOST, true, true),
        (ID, Ipv4Addr::UNSPECIFIED, true, true),
        (ID, Ipv4Addr::LOCALHOST, true, false),
    ] {
        let mut rt = runtime();
        Arc::get_mut(&mut rt.transports)
            .unwrap()
            .register(Arc::new(PlanOnlyTls));
        let mut manager = RuleManager::new(rt);
        let addr = UdpSocket::bind(local(0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let initial = update(ID, addr.port(), Protocol::Udp, 1);
        let failures = manager
            .apply_verified_view(&[initial], &direct, &keep)
            .await;
        assert!(failures.is_empty(), "{failures:?}");
        // Publish both views in one poll so the retiring worker still owns the socket.
        assert!(
            manager
                .apply_verified_view(&[], &direct, &keep)
                .await
                .is_empty()
        );

        let mut candidate = rule(id, addr.port(), Protocol::Udp);
        candidate.version = 3;
        candidate.listen_ip = ip.into();
        candidate.hops = vec![HOP];
        let mut next = hop(HOP, local(443));
        next.scheme = "tls".into();
        let routes = HashMap::from([(id, vec![next])]);
        if verified {
            manager.set_verified_udp_mux_rules([id]);
        } else {
            manager = manager.with_udp_mux_rules([id]);
        }
        let force = HashSet::from([id]);
        let failures = manager
            .apply_verified_view(
                &[Arc::new(candidate)],
                &routes,
                if forced { &force } else { &keep },
            )
            .await;
        assert_eq!(failures[&id].kind(), io::ErrorKind::AddrInUse);
        assert!(manager.listeners().next().is_none());
        assert_eq!(manager.version(id), None);
        // Only a cutoff for the original owner may stop its drain.
        if !forced || id != ID {
            let error = std::net::UdpSocket::bind(addr).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        }
        manager.shutdown().await;
    }
}
