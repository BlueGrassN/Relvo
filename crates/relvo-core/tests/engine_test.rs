use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relvo_core::dns::DnsResolver;
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::{GuardModule, SourceIpPolicy};
use relvo_core::tcp::TcpConfig;
use relvo_core::{
    BoxedSessionAcceptor, ConnectionContext, CoreError, ListenerConfig, ResolvedHop, RouteDecision,
    TargetEndpoint, TargetSelector, TransportError, TransportFactory, TunnelEndpoint,
    TunnelSession,
};
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::frame::read_header;
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use uuid::Uuid;

#[path = "engine/ownership.rs"]
mod ownership;
#[path = "engine/recovery.rs"]
mod recovery;
#[path = "engine/route_bounds.rs"]
mod route_bounds;
#[path = "engine/shared_sni.rs"]
mod shared_sni;

const ID: Uuid = Uuid::from_u128(1);
const HOP: Uuid = Uuid::from_u128(2);
const LOCAL: Uuid = Uuid::from_u128(3);
const OTHER: Uuid = Uuid::from_u128(4);
const WAIT: Duration = Duration::from_secs(4);

fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

async fn listener() -> TcpListener {
    TcpListener::bind(local(0)).await.unwrap()
}

async fn free() -> u16 {
    listener().await.local_addr().unwrap().port()
}

fn runtime() -> Runtime {
    let mut registry = TransportRegistry::new();
    registry.register(Arc::new(RawTransportModule));
    Runtime {
        local_node: LOCAL,
        routes: HashMap::new(),
        transports: Arc::new(registry),
        dns: Arc::new(DnsResolver::new().unwrap()),
        pipes: Arc::new(PipePool::new(8, 0)),
        udp_workers: NonZeroUsize::MIN,
        udp_capacity: NonZeroUsize::new(8).unwrap(),
        udp_idle_secs: NonZeroU64::new(30).unwrap(),
    }
}

fn rule(id: Uuid, port: u16, protocol: Protocol) -> Rule {
    Rule {
        version: 1,
        listen_ip: local(0).ip(),
        ports: port..=port,
        mapping: PortMapMode::PortToPort,
        protocol,
        cutoff: CutoffMode::KeepExisting,
        hops: vec![],
        target: TargetEndpoint {
            host: "198.18.0.1".into(),
            port: 443,
            dns_policy: DnsPolicy::System,
            weight: 1,
            // 198.18.0.1 is the fake-public fixture the netns launcher DNATs
            // to loopback; SSRF treats 198.18.0.0/15 as LAN space, so rules
            // built here must opt in. Cases below that must stay blocked use
            // loopback/port-25 targets, which remain denied either way.
            allow_private_lan: true,
        },
        guard: Arc::new(GuardModule::default()),
        tcp: TcpConfig {
            rule_id: id,
            ..Default::default()
        },
        udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
        udp_idle_override: None,
    }
}

fn hop(id: Uuid, addr: SocketAddr) -> ResolvedHop {
    ResolvedHop {
        hop_index: 0,
        node_id: id,
        scheme: "raw".into(),
        endpoint: addr.to_string(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: HashMap::new(),
    }
}

fn tunneled(port: u16, version: u64) -> Arc<Rule> {
    let mut r = rule(ID, port, Protocol::Tcp);
    r.hops = vec![Uuid::nil()];
    r.target.host = format!("Version-{version}.invalid.");
    r.version = version;
    Arc::new(r)
}

async fn connect(port: u16, server: &TcpListener, version: u64) -> (TcpStream, TcpStream) {
    let client = TcpStream::connect(local(port)).await.unwrap();
    let (mut peer, _) = server.accept().await.unwrap();
    let frame = read_header(&mut peer).await.unwrap();
    assert_eq!(frame.target, format!("Version-{version}.invalid.:443"));
    assert_eq!(frame.rule_id, ID);
    (client, peer)
}

async fn exchange((client, peer): &mut (TcpStream, TcpStream), byte: u8) {
    peer.write_u8(byte).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), byte);
    client.write_u8(byte).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), byte);
}

#[tokio::test]
async fn initially_unlimited_tcp_tunnel_shares_the_first_limit_without_reconnecting() {
    const BURST: usize = 1024 * 1024;
    timeout(WAIT, async {
        let server = listener().await;
        let port = free().await;
        let mut rt = runtime();
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let mut manager = RuleManager::new(rt);
        let paced = |version| {
            let mut rule = tunneled(port, version);
            let config = &mut Arc::get_mut(&mut rule).unwrap().tcp;
            config.rate_up_bytes_per_sec = 1;
            config.rate_down_bytes_per_sec = 1;
            config.rate_burst_bytes = BURST;
            rule
        };

        manager.apply(&[tunneled(port, 1)]).await.unwrap();
        let mut prior = connect(port, &server, 1).await;
        exchange(&mut prior, 1).await;
        manager.apply(&[paced(2)]).await.unwrap();
        let mut fresh = connect(port, &server, 2).await;

        // Spend both bursts on the new connection. Even a single byte on
        // the previously idle, originally unlimited pair must now wait.
        let bytes = vec![9; BURST];
        let mut received = vec![0; BURST];
        tokio::try_join!(fresh.0.write_all(&bytes), fresh.1.read_exact(&mut received)).unwrap();
        assert_eq!(received, bytes);
        tokio::try_join!(fresh.1.write_all(&bytes), fresh.0.read_exact(&mut received)).unwrap();
        assert_eq!(received, bytes);

        for (version, pair) in [(3, &mut prior), (5, &mut fresh)] {
            pair.0.write_u8(2).await.unwrap();
            pair.1.write_u8(3).await.unwrap();
            let wait = Duration::from_millis(40);
            assert!(timeout(wait, pair.1.read_u8()).await.is_err());
            assert!(timeout(wait, pair.0.read_u8()).await.is_err());
            manager.apply(&[tunneled(port, version)]).await.unwrap();
            assert_eq!(pair.1.read_u8().await.unwrap(), 2);
            assert_eq!(pair.0.read_u8().await.unwrap(), 3);
            exchange(pair, 4).await;
            if version == 3 {
                // Clearing and restoring a limit must not mint another burst.
                manager.apply(&[paced(4)]).await.unwrap();
            }
        }
        exchange(&mut prior, 5).await;
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_reload_and_retirement_preserve_established_streams() {
    timeout(WAIT, async {
        let server = listener().await;
        let port = free().await;
        let mut rt = runtime();
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let mut manager = RuleManager::new(rt);
        let one = tunneled(port, 1);
        manager.apply(std::slice::from_ref(&one)).await.unwrap();
        let mut first = connect(port, &server, 1).await;
        manager.apply(&[one]).await.unwrap();
        manager.apply(&[tunneled(port, 2)]).await.unwrap();
        let mut second = connect(port, &server, 2).await;
        exchange(&mut first, 1).await;
        manager.apply(&[]).await.unwrap();
        assert!(TcpStream::connect(local(port)).await.is_err());
        exchange(&mut first, 2).await;
        exchange(&mut second, 3).await;
        manager.shutdown().await;
        assert_eq!(first.0.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_cutoff_reaches_sessions_across_kept_generations() {
    timeout(WAIT, async {
        let server = listener().await;
        let port = free().await;
        let mut rt = runtime();
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let mut manager = RuleManager::new(rt);
        manager.apply(&[tunneled(port, 1)]).await.unwrap();
        let mut first = connect(port, &server, 1).await;
        manager.apply(&[tunneled(port, 2)]).await.unwrap();
        let mut second = connect(port, &server, 2).await;
        let mut third = tunneled(port, 3);
        Arc::get_mut(&mut third).unwrap().cutoff = CutoffMode::ForceTerminate;
        manager.apply(&[third]).await.unwrap();
        assert_eq!(first.0.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(second.0.read(&mut [0]).await.unwrap(), 0);
        let mut last = connect(port, &server, 3).await;
        manager.apply(&[]).await.unwrap();
        assert_eq!(last.0.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_force_cutoff_retires_a_rule_serving_udp() {
    for protocol in [Protocol::TcpUdp, Protocol::Udp] {
        let port = free().await;
        let mut manager = RuleManager::new(runtime());
        let first = Arc::new(rule(ID, port, protocol));
        manager.apply(&[first]).await.unwrap();
        let mut replacement = rule(ID, port, Protocol::Tcp);
        replacement.version = 2;
        replacement.cutoff = CutoffMode::ForceTerminate;
        manager.apply(&[Arc::new(replacement)]).await.unwrap();
        assert_eq!(manager.version(ID), Some(2));
        assert_eq!(manager.listeners().count(), 1);
        timeout(WAIT, async {
            while UdpSocket::bind(local(port)).await.is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        manager.shutdown().await;
    }
}

#[tokio::test]
async fn late_bind_failure_releases_staged_socket_and_keeps_old_handler() {
    timeout(WAIT, async {
        let server = listener().await;
        let occupied = listener().await;
        let port = free().await;
        let mut rt = runtime();
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let mut manager = RuleManager::new(rt);
        manager.apply(&[tunneled(port, 1)]).await.unwrap();
        let staged = free().await;
        let candidate = rule(OTHER, staged, Protocol::TcpUdp);
        let conflict = rule(LOCAL, occupied.local_addr().unwrap().port(), Protocol::Tcp);
        let err = manager
            .apply(&[tunneled(port, 2), Arc::new(candidate), Arc::new(conflict)])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(manager.listeners().count(), 1);
        assert_eq!(manager.version(ID), Some(1));
        assert_eq!(manager.version(OTHER), None);
        let _tcp = TcpListener::bind(local(staged)).await.unwrap();
        let _udp = UdpSocket::bind(local(staged)).await.unwrap();
        exchange(&mut connect(port, &server, 1).await, 1).await;
    })
    .await
    .unwrap();
}

#[test]
fn failed_udp_worker_preparation_preserves_the_previous_listener() -> io::Result<()> {
    use std::net::UdpSocket as Socket;
    use tokio::runtime::Builder;

    let full = Builder::new_current_thread().enable_all().build()?;
    let old = Socket::bind(local(0))?.local_addr()?;
    let mut manager = full.block_on(async {
        let mut manager = RuleManager::new(runtime());
        let initial = Arc::new(rule(ID, old.port(), Protocol::Udp));
        manager.apply(&[initial]).await?;
        Ok::<_, io::Error>(manager)
    })?;
    let new = Socket::bind(local(0))?.local_addr()?;
    let mut moved = rule(ID, new.port(), Protocol::Udp);
    moved.version = 2;
    let no_timer = Builder::new_current_thread().enable_io().build()?;
    let update = [Arc::new(moved)];
    let error = no_timer.block_on(manager.apply(&update)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(manager.version(ID), Some(1));
    assert!(manager.listeners().copied().eq([(old, Protocol::Udp)]));
    assert_eq!(
        Socket::bind(old).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    let _released = Socket::bind(new)?;
    full.block_on(manager.shutdown());
    let _old = Socket::bind(old)?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn udp_inode(addr: SocketAddr) -> String {
    let address = format!("0100007F:{:04X}", addr.port());
    // A concurrent socket close can shift the rows between procfs reads.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        if let Some(inode) = std::fs::read_to_string("/proc/net/udp")
            .unwrap()
            .lines()
            .find_map(|row| {
                let mut fields = row.split_whitespace();
                if fields.nth(1)? != address {
                    return None;
                }
                fields.nth(7).map(str::to_owned)
            })
        {
            return inode;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "missing UDP socket {addr}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn udp_reloads_in_place_with_distinct_tcp_key_and_canonical_ip() {
    let port = free().await;
    let mut manager = RuleManager::new(runtime());
    let mut one = rule(ID, port, Protocol::TcpUdp);
    one.listen_ip = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    let old_guard = Arc::downgrade(&one.guard);
    manager.apply(&[Arc::new(one)]).await.unwrap();
    assert!(
        manager
            .listeners()
            .any(|k| *k == (local(port), Protocol::Udp))
    );
    assert!(
        manager
            .listeners()
            .any(|k| *k == (local(port), Protocol::Tcp))
    );
    #[cfg(target_os = "linux")]
    let inode = udp_inode(local(port)).await;
    let mut two = rule(ID, port, Protocol::Udp);
    two.version = 2;
    two.target.port = 444;
    let guard = Arc::downgrade(&two.guard);
    manager.apply(&[Arc::new(two)]).await.unwrap();
    #[cfg(target_os = "linux")]
    assert_eq!(udp_inode(local(port)).await, inode);
    recovery::wait_guard_release(&old_guard).await;
    assert!(guard.upgrade().is_some());
    assert_eq!(
        UdpSocket::bind(local(port)).await.unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    let _tcp = TcpListener::bind(local(port)).await.unwrap();
    manager.apply(&[]).await.unwrap();
    recovery::wait_guard_release(&guard).await;
    let _udp = recovery::wait_rebind(local(port)).await;
}

#[tokio::test]
async fn late_guard_and_family_errors_leave_previous_publications_live() {
    let port = free().await;
    let mut manager = RuleManager::new(runtime());
    let mut initial = rule(ID, port, Protocol::TcpUdp);
    initial.guard = Arc::new(GuardModule::new(
        SourceIpPolicy::parse(&[], &["127.0.0.1"]).unwrap(),
        None,
    ));
    manager.apply(&[Arc::new(initial)]).await.unwrap();
    for (host, target, source, kind) in [
        (
            "::ffff:127.0.0.1",
            80,
            None,
            io::ErrorKind::PermissionDenied,
        ),
        ("198.18.0.1", 25, None, io::ErrorKind::PermissionDenied),
        (
            "198.18.0.1",
            80,
            Some("::1".parse().unwrap()),
            io::ErrorKind::InvalidInput,
        ),
    ] {
        let mut update = rule(ID, port, Protocol::TcpUdp);
        update.version = 2;
        let proposed = Arc::downgrade(&update.guard);
        let mut bad = rule(OTHER, free().await, Protocol::Udp);
        bad.target.host = host.into();
        bad.target.port = target;
        bad.tcp.direct_options.bind_ip = source;
        assert_eq!(
            manager
                .apply(&[Arc::new(update), Arc::new(bad)])
                .await
                .unwrap_err()
                .kind(),
            kind
        );
        assert!(proposed.upgrade().is_none());
        assert_eq!(manager.version(ID), Some(1));
        assert_eq!(manager.version(OTHER), None);
    }
    timeout(WAIT, async {
        for _ in 0..21 {
            let mut client = TcpStream::connect(local(port)).await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
        while manager.errors(ID).unwrap().len() != 20 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(manager.errors(ID).unwrap(), vec!["policy"; 20]);
    manager.apply(&[]).await.unwrap();
    assert!(manager.errors(ID).is_none());
}

#[tokio::test]
async fn rejects_ambiguous_identity_and_unrepresentable_ranges() {
    let port = free().await;
    let first = Arc::new(rule(ID, port, Protocol::Tcp));
    let mut manager = RuleManager::new(runtime());
    manager.apply(std::slice::from_ref(&first)).await.unwrap();
    for (other, kind) in [
        (rule(ID, port, Protocol::Udp), io::ErrorKind::InvalidInput),
        (rule(OTHER, port, Protocol::Tcp), io::ErrorKind::AddrInUse),
        (
            rule(Uuid::nil(), port, Protocol::Udp),
            io::ErrorKind::InvalidInput,
        ),
    ] {
        let error = manager
            .apply(&[first.clone(), Arc::new(other)])
            .await
            .unwrap_err();
        assert_eq!(error.kind(), kind);
    }
    for (bounds, target) in [(1..=257, 1), (0..=1, 1), (1..=2, u16::MAX)] {
        let mut bad = rule(OTHER, port, Protocol::Tcp);
        bad.ports = bounds;
        bad.mapping = PortMapMode::Range1To1;
        bad.target.port = target;
        assert!(
            manager
                .apply(&[first.clone(), Arc::new(bad)])
                .await
                .is_err()
        );
    }
    assert_eq!(manager.listeners().count(), 1);
    assert!(
        manager
            .apply(&[Arc::new(rule(ID, port, Protocol::Udp))])
            .await
            .is_err()
    );
    assert_eq!(manager.version(ID), Some(1));
}

#[tokio::test]
async fn expanded_ports_select_the_mapped_target_in_the_tunnel_header() {
    timeout(WAIT, async {
        let server = listener().await;
        let mut rt = runtime();
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let mut manager = RuleManager::new(rt);
        let port = loop {
            let port = free().await;
            if port == u16::MAX {
                continue;
            }
            let mut r = tunneled(port, 1);
            let spec = Arc::get_mut(&mut r).unwrap();
            spec.mapping = PortMapMode::Range1To1;
            spec.ports = port..=port + 1;
            match manager.apply(&[r]).await {
                Ok(()) => break port,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => (),
                Err(e) => panic!("{e}"),
            }
        };
        for (version, expected) in [(1, [443, 444]), (2, [443, 443])] {
            if version == 2 {
                let mut r = tunneled(port, 2);
                Arc::get_mut(&mut r).unwrap().ports = port..=port + 1;
                manager.apply(&[r]).await.unwrap();
            }
            for (listen, target) in (port..=port + 1).zip(expected) {
                let _client = TcpStream::connect(local(listen)).await.unwrap();
                let (mut peer, _) = server.accept().await.unwrap();
                assert_eq!(
                    read_header(&mut peer).await.unwrap().target,
                    format!("Version-{version}.invalid.:{target}")
                );
            }
        }
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

struct FactoryRecordingSelector {
    base: RouteDecision,
    calls: Arc<Mutex<Vec<Uuid>>>,
}

#[async_trait::async_trait]
impl TargetSelector for FactoryRecordingSelector {
    async fn select_route(
        &self,
        rule_id: Uuid,
        _: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError> {
        self.calls.lock().unwrap().push(rule_id);
        let mut route = self.base.clone();
        if let Some(target) = route.target.as_mut() {
            "FromFactory.invalid.".clone_into(&mut target.host);
        }
        Ok(route)
    }

    async fn report_outcome(&self, _: Uuid, _: &str, _: bool, _: Option<u32>) {}
}

#[tokio::test]
async fn selector_factory_selector_is_consulted_per_connection() {
    timeout(WAIT, async {
        let server = listener().await;
        let port = free().await;
        let mut rt = runtime();
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let factory_seen: Arc<Mutex<Vec<(Uuid, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let selector_calls: Arc<Mutex<Vec<Uuid>>> = Arc::new(Mutex::new(Vec::new()));
        let factory_seen_in_factory = factory_seen.clone();
        let selector_calls_in_factory = selector_calls.clone();
        let mut manager = RuleManager::new(rt).with_selector_factory(Some(Arc::new(
            move |route: &RouteDecision| -> Arc<dyn TargetSelector> {
                factory_seen_in_factory.lock().unwrap().push((
                    route.rule_id,
                    route
                        .target
                        .as_ref()
                        .map_or_else(String::new, |target| target.host.clone()),
                ));
                Arc::new(FactoryRecordingSelector {
                    base: route.clone(),
                    calls: selector_calls_in_factory.clone(),
                })
            },
        )));
        manager.apply(&[tunneled(port, 1)]).await.unwrap();
        assert_eq!(
            factory_seen.lock().unwrap().as_slice(),
            &[(ID, "Version-1.invalid.".to_owned())]
        );
        let client = TcpStream::connect(local(port)).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let frame = read_header(&mut peer).await.unwrap();
        assert_eq!(frame.target, "FromFactory.invalid.:443");
        assert_eq!(frame.rule_id, ID);
        exchange(&mut (client, peer), 9).await;
        assert_eq!(selector_calls.lock().unwrap().as_slice(), &[ID]);
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

struct PanicOnce(std::sync::atomic::AtomicBool);

#[async_trait::async_trait]
impl TransportFactory for PanicOnce {
    fn scheme(&self) -> &'static str {
        "raw"
    }
    async fn connect(
        &self,
        endpoint: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        assert!(
            !self.0.swap(false, std::sync::atomic::Ordering::Relaxed),
            "fixture panic"
        );
        RawTransportModule.connect(endpoint).await
    }
    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        RawTransportModule.listen(cfg).await
    }
}

#[tokio::test]
async fn child_panic_releases_guard_and_listener_accepts_another_client() {
    timeout(WAIT, async {
        let server = listener().await;
        let port = free().await;
        let mut rt = runtime();
        Arc::get_mut(&mut rt.transports)
            .unwrap()
            .register(Arc::new(PanicOnce(true.into())));
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let mut manager = RuleManager::new(rt);
        let rule = tunneled(port, 1);
        let guard = rule.guard.clone();
        manager.apply(&[rule]).await.unwrap();
        let mut first = TcpStream::connect(local(port)).await.unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(guard.active_connections(), 0);
        exchange(&mut connect(port, &server, 1).await, 7).await;
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wildcard_cannot_shadow_specific_udp_listener_in_a_reuse_group() {
    let port = free().await;
    let mut rt = runtime();
    rt.udp_workers = NonZeroUsize::new(2).unwrap();
    let mut manager = RuleManager::new(rt);
    let specific = Arc::new(rule(ID, port, Protocol::Udp));
    manager
        .apply(std::slice::from_ref(&specific))
        .await
        .unwrap();
    let mut wildcard = rule(OTHER, port, Protocol::Udp);
    wildcard.listen_ip = Ipv4Addr::UNSPECIFIED.into();
    let wildcard = Arc::new(wildcard);
    for desired in [vec![specific, wildcard.clone()], vec![wildcard]] {
        let error = manager.apply(&desired).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(
            manager.listeners().copied().collect::<Vec<_>>(),
            [(local(port), Protocol::Udp)]
        );
    }
    manager.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn staged_specific_udp_bind_cannot_steal_from_live_wildcard() {
    let mut rt = runtime();
    rt.udp_workers = NonZeroUsize::new(2).unwrap();
    let mut manager = RuleManager::new(rt);
    let port = UdpSocket::bind(local(0))
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut wildcard = rule(ID, port, Protocol::Udp);
    wildcard.listen_ip = Ipv4Addr::UNSPECIFIED.into();
    manager.apply(&[Arc::new(wildcard)]).await.unwrap();
    let mut specific = rule(ID, port, Protocol::Udp);
    specific.version = 2;
    let specific = Arc::new(specific);
    let occupied = listener().await;
    let late = Arc::new(rule(
        OTHER,
        occupied.local_addr().unwrap().port(),
        Protocol::Tcp,
    ));
    for desired in [vec![specific.clone(), late], vec![specific]] {
        let error = manager.apply(&desired).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(manager.version(ID), Some(1));
        assert_eq!(manager.version(OTHER), None);
        assert_eq!(manager.listeners().count(), 1);
    }
    manager.shutdown().await;
}

#[tokio::test]
async fn rejects_self_repeated_unauthorized_and_excess_hops() {
    let server = listener().await;
    let port = free().await;
    for (authorized, requested) in [
        (vec![LOCAL], vec![LOCAL]),
        (vec![HOP, HOP], vec![HOP, HOP]),
        (vec![HOP], vec![OTHER]),
        (vec![HOP], vec![]),
        (
            vec![HOP, OTHER, ID, Uuid::from_u128(9)],
            vec![HOP, OTHER, ID, Uuid::from_u128(9)],
        ),
    ] {
        let mut rt = runtime();
        rt.routes.insert(
            ID,
            authorized
                .into_iter()
                .map(|id| hop(id, server.local_addr().unwrap()))
                .collect(),
        );
        let mut manager = RuleManager::new(rt);
        let mut r = rule(ID, port, Protocol::Tcp);
        r.hops = requested;
        assert_eq!(
            manager.apply(&[Arc::new(r)]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(manager.listeners().count(), 0);
        assert!(manager.version(ID).is_none());
    }
}

#[cfg(target_os = "linux")]
mod isolated {
    use super::*;

    pub(super) fn assert_namespace_fixture() {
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

    pub(super) async fn socket() -> UdpSocket {
        UdpSocket::bind(local(0)).await.unwrap()
    }

    pub(super) fn udp_rule(listen: SocketAddr, version: u64, target: &UdpSocket) -> Rule {
        let mut r = rule(ID, listen.port(), Protocol::Udp);
        r.listen_ip = listen.ip();
        r.version = version;
        r.target.port = target.local_addr().unwrap().port();
        r.tcp.direct_options.bind_ip = Some(local(0).ip());
        r
    }

    fn manager(idle: u64) -> RuleManager {
        let mut rt = runtime();
        rt.udp_workers = NonZeroUsize::new(4).unwrap();
        rt.udp_idle_secs = NonZeroU64::new(idle).unwrap();
        RuleManager::new(rt)
    }

    pub(super) async fn receive(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
        let mut buf = [0; 64];
        let (len, src) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], expected);
        src
    }

    pub(super) use super::recovery::wait_rebind;

    #[tokio::test]
    #[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
    async fn unlimited_udp_owner_can_throttle_downstream_without_a_new_client_packet() {
        use relvo_core::guard::UserBudgets;
        use relvo_core::metrics::RuleMetrics;

        assert_namespace_fixture();
        timeout(WAIT, async {
            let target = socket().await;
            let client = socket().await;
            let listen = socket().await.local_addr().unwrap();
            let mut manager = manager(30);
            let mut budgets = UserBudgets::default();
            let owner = budgets.policy(OTHER, ID, [0, 0], None);
            let guard = Arc::new(GuardModule::default().with_flow_policy(owner.clone()));
            let metrics = Arc::new(RuleMetrics::default());
            let mut route = udp_rule(listen, 1, &target);
            route.guard = guard;
            route.tcp.metrics = Some(metrics.clone());
            manager.apply(&[Arc::new(route)]).await.unwrap();
            client.send_to(b"open", listen).await.unwrap();
            let source = receive(&target, b"open").await;
            target.send_to(b"first", source).await.unwrap();
            assert_eq!(receive(&client, b"first").await, listen);

            // Spend this user's credit on another rule. No further client
            // datagram can cause the reply pump to pick up a newer route.
            let other = budgets.policy(OTHER, HOP, [0, 1], None);
            assert_eq!(other.debit(false, 262_144, true).await, 262_144);
            for seq in 0..8 {
                target.send_to(&[seq; 64], source).await.unwrap();
            }
            assert!(
                timeout(Duration::from_millis(100), client.recv(&mut [0; 64]))
                    .await
                    .is_err()
            );
            assert_eq!(metrics.raw_out.load(), 5);
            let restored = budgets.policy(OTHER, ID, [0, 0], None);
            assert!(Arc::ptr_eq(&restored, &owner));
            for seq in 0..8 {
                assert_eq!(receive(&client, &[seq; 64]).await, listen);
            }
            assert_eq!(metrics.raw_out.load(), 5 + 8 * 64);
            assert_eq!(metrics.raw_in.load(), 4);
            assert_eq!(metrics.active_udp_sessions.load(), 1);
            manager.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
    async fn moved_udp_port_drains_and_reserves_the_old_key() {
        assert_namespace_fixture();
        timeout(Duration::from_secs(8), async {
            let (target, new_target) = (socket().await, socket().await);
            let (peer, fresh) = (socket().await, socket().await);
            let mut manager = manager(2);
            let old = socket().await.local_addr().unwrap();
            let mut first = udp_rule(old, 1, &target);
            first.protocol = Protocol::TcpUdp;
            let old_guard = first.guard.clone();
            manager.apply(&[Arc::new(first)]).await.unwrap();
            peer.send_to(b"open", old).await.unwrap();
            let upstream = receive(&target, b"open").await;
            target.send_to(b"still live", upstream).await.unwrap();
            assert_eq!(receive(&peer, b"still live").await, old);
            let new = socket().await.local_addr().unwrap();
            let moved = Arc::new(udp_rule(new, 2, &new_target));

            // A late failure after staging the move must leave the old listener serving.
            let occupied = listener().await;
            let block = rule(OTHER, occupied.local_addr().unwrap().port(), Protocol::Tcp);
            let error = manager
                .apply(&[moved.clone(), Arc::new(block)])
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
            assert_eq!(manager.version(ID), Some(1));
            drop(UdpSocket::bind(new).await.unwrap());
            peer.send_to(b"before move", old).await.unwrap();
            assert_eq!(receive(&target, b"before move").await, upstream);

            timeout(Duration::from_millis(500), manager.apply(&[moved]))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                manager.listeners().copied().collect::<Vec<_>>(),
                [(new, Protocol::Udp)]
            );
            for ip in [old.ip(), Ipv4Addr::UNSPECIFIED.into()] {
                let candidate = udp_rule(SocketAddr::new(ip, old.port()), 3, &new_target);
                let error = manager.apply(&[Arc::new(candidate)]).await.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
                assert_eq!(manager.version(ID), Some(2));
            }
            target.send_to(b"delayed reply", upstream).await.unwrap();
            assert_eq!(receive(&peer, b"delayed reply").await, old);
            fresh.send_to(b"reject", old).await.unwrap();
            fresh.send_to(b"new session", new).await.unwrap();
            let new_upstream = receive(&new_target, b"new session").await;
            new_target
                .send_to(b"new reply", new_upstream)
                .await
                .unwrap();
            assert_eq!(receive(&fresh, b"new reply").await, new);
            assert!(
                timeout(Duration::from_millis(150), target.recv(&mut [0]))
                    .await
                    .is_err()
            );
            assert_eq!(old_guard.active_connections(), 1);
            peer.send_to(b"still pinned", old).await.unwrap();
            assert_eq!(receive(&target, b"still pinned").await, upstream);

            drop(wait_rebind(old).await);
            assert_eq!(old_guard.active_connections(), 0);
            let reclaimed = Arc::new(udp_rule(old, 3, &new_target));
            manager.apply(&[reclaimed]).await.unwrap();
            peer.send_to(b"reclaimed", old).await.unwrap();
            let src = receive(&new_target, b"reclaimed").await;
            new_target.send_to(b"third reply", src).await.unwrap();
            assert_eq!(receive(&peer, b"third reply").await, old);
            manager.shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
    async fn shutdown_and_drop_release_active_and_retiring_udp_keys() {
        assert_namespace_fixture();
        timeout(WAIT, async {
            for shutdown in [true, false] {
                let (target, peer) = (socket().await, socket().await);
                let mut manager = manager(60);
                let old = socket().await.local_addr().unwrap();
                let one = Arc::new(udp_rule(old, 1, &target));
                let old_guard = one.guard.clone();
                manager.apply(&[one]).await.unwrap();
                peer.send_to(b"old", old).await.unwrap();
                receive(&target, b"old").await;
                let new = socket().await.local_addr().unwrap();
                let two = Arc::new(udp_rule(new, 2, &target));
                let new_guard = two.guard.clone();
                manager.apply(&[two]).await.unwrap();
                peer.send_to(b"new", new).await.unwrap();
                receive(&target, b"new").await;
                assert_eq!(old_guard.active_connections(), 1);
                assert_eq!(new_guard.active_connections(), 1);
                if shutdown {
                    manager.shutdown().await;
                    drop(UdpSocket::bind(old).await.unwrap());
                    drop(UdpSocket::bind(new).await.unwrap());
                } else {
                    drop(manager);
                    drop(wait_rebind(old).await);
                    drop(wait_rebind(new).await);
                }
                assert_eq!(old_guard.active_connections(), 0);
                assert_eq!(new_guard.active_connections(), 0);
            }
        })
        .await
        .unwrap();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires loopback netns with 198.18.0.1 DNAT to 127.0.0.1"]
async fn direct_udp_echo_is_metered_raw_in_and_out() {
    timeout(WAIT, async {
        let echo = UdpSocket::bind(local(0)).await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let backend = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });
        let mut manager = RuleManager::new(runtime());
        let listen = free().await;
        let metrics = Arc::new(relvo_core::metrics::RuleMetrics::default());
        let mut r = rule(ID, listen, Protocol::Udp);
        r.target.host = "198.18.0.1".into();
        r.target.port = echo_port;
        r.tcp.direct_options.bind_ip = Some(Ipv4Addr::LOCALHOST.into());
        r.tcp.metrics = Some(metrics.clone());
        manager.apply(&[Arc::new(r)]).await.unwrap();
        let client = UdpSocket::bind(local(0)).await.unwrap();
        client.send_to(b"hello-udp", local(listen)).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(WAIT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello-udp");
        timeout(WAIT, async {
            while metrics.raw_in.load() != 9 || metrics.raw_out.load() != 9 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let delta = metrics.drain_delta();
        assert_eq!(delta.raw_in, 9);
        assert_eq!(delta.raw_out, 9);
        backend.abort();
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires loopback netns with 198.18.0.1 DNAT to 127.0.0.1"]
async fn udp_rate_hot_reload_applies_without_rebinding() {
    timeout(WAIT, async {
        let echo = UdpSocket::bind(local(0)).await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let backend = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });
        let mut manager = RuleManager::new(runtime());
        let listen = free().await;
        let metrics = Arc::new(relvo_core::metrics::RuleMetrics::default());
        let make_rule = |version: u64, bps: u64| {
            let mut r = rule(ID, listen, Protocol::Udp);
            r.version = version;
            r.target.host = "198.18.0.1".into();
            r.target.port = echo_port;
            r.tcp.direct_options.bind_ip = Some(Ipv4Addr::LOCALHOST.into());
            r.tcp.metrics = Some(metrics.clone());
            r.tcp.rate_up_bytes_per_sec = bps;
            r.tcp.rate_down_bytes_per_sec = bps;
            Arc::new(r)
        };
        manager.apply(&[make_rule(1, 1_000_000)]).await.unwrap();
        manager.apply(&[make_rule(2, 0)]).await.unwrap();
        assert_eq!(manager.version(ID), Some(2));
        let client = UdpSocket::bind(local(0)).await.unwrap();
        client
            .send_to(b"after-reload", local(listen))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(WAIT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"after-reload");
        timeout(WAIT, async {
            while metrics.raw_in.load() != 12 || metrics.raw_out.load() != 12 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        backend.abort();
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn reaudit_direct_udp_clear_timeout_uses_runtime_default() {
    use relvo_core::metrics::RuleMetrics;
    // The listener and client use loopback. Direct targets reject 127/8,
    // so bind the sink to an RFC 1918 address on this same machine.
    let Some(private) = nix::ifaddrs::getifaddrs()
        .unwrap()
        .filter_map(|nic| {
            nic.address?
                .as_sockaddr_in()
                .map(nix::sys::socket::SockaddrIn::ip)
        })
        .find(Ipv4Addr::is_private)
    else {
        eprintln!("skipping UDP socket exercise: no local private IPv4 address");
        return;
    };
    let sink = UdpSocket::bind((private, 0)).await.unwrap();
    let listen = UdpSocket::bind(local(0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let mut rt = runtime();
    rt.udp_idle_secs = NonZeroU64::new(60).unwrap();
    let mut manager = RuleManager::new(rt);
    let metrics = Arc::new(RuleMetrics::default());
    for (version, override_secs) in [(1, Some(1)), (2, None)] {
        let mut udp = rule(ID, listen.port(), Protocol::Udp);
        udp.version = version;
        udp.target.host = private.to_string();
        udp.target.port = sink.local_addr().unwrap().port();
        udp.udp_idle_override = override_secs.map(Duration::from_secs);
        udp.tcp.metrics = Some(metrics.clone());
        manager.apply(&[Arc::new(udp)]).await.unwrap();
    }
    let client = UdpSocket::bind(local(0)).await.unwrap();
    client.send_to(b"local", listen).await.unwrap();
    let mut received = [0u8; 16];
    let size = timeout(WAIT, sink.recv(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..size], b"local");
    assert_eq!(metrics.active_udp_sessions.load(), 1);
    tokio::time::sleep(Duration::from_millis(3200)).await;
    let active = metrics.active_udp_sessions.load();
    manager.shutdown().await;
    assert_eq!(
        active, 1,
        "a new session should use the 60s default after clear"
    );
}
