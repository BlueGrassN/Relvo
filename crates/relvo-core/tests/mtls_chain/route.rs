use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::{GuardModule, SourceIpPolicy};
use relvo_core::metrics::RuleMetrics;
use relvo_core::tcp::{TcpConfig, pacing::RateBuckets};
use relvo_core::tunnel_server::{EgressPolicy, TunnelListener, TunnelPolicy, TunnelServerModule};
use relvo_core::{CoreError, ListenerConfig, ResolvedHop, TargetEndpoint, TunnelEndpoint};
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::generate_keypair;
use relvo_proto::stage::{CAPABILITY, Stage};
use relvo_proto::v1::OutboundProxyProto;
use relvo_proto::v1::{
    CutoffMode, DnsPolicy, EgressRulePolicy, PortMapMode, Protocol, RouteLifecycleState,
};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{DEFAULT_HOP_TTL, FrameCmd, RvFrameHeader};
use relvo_transport::proxy_proto::ProxyProtoMode;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use uuid::Uuid;

use super::{BIND, HOST, dns::Dns};

pub(super) const RULE: Uuid = Uuid::from_u128(8);
const PLAN: [u8; 16] = [9; 16];

pub(super) fn node(index: u8) -> Uuid {
    Uuid::from_bytes([index + 1; 16])
}

pub(super) fn name(index: u8) -> String {
    format!("hop-{index}.chain.test")
}

pub(super) fn certificates() -> impl Fn(u8) -> TransportRegistry {
    let now = SystemTime::now().into();
    let root = RootCa::generate("Route test CA", now).unwrap();
    let panel = generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    crl.update(&CrlSnapshot::sign(&panel, 1, now.timestamp(), &[]).unwrap())
        .unwrap();
    let policy = MtlsPeerPolicy::new(crl);
    move |index| {
        let cert = root
            .issue_node(node(index).into_bytes(), &[&name(index)], &[], now)
            .unwrap();
        let tls = TlsTransportModule::new(&policy, &root.certificate_pem(), &cert).unwrap();
        let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
        let mut registry = TransportRegistry::new();
        registry.register_private(tls, wss);
        registry
    }
}

enum Action {
    Relay(TunnelEndpoint),
    Egress(Box<EgressPolicy>),
}

struct Policy {
    index: u8,
    remaining: u8,
    cmd: FrameCmd,
    port: u16,
    action: Action,
    proxy: bool,
}

impl Policy {
    fn verify(
        &self,
        scheme: &str,
        peer: SocketAddr,
        identity: Option<Uuid>,
        frame: &RvFrameHeader,
    ) {
        assert_eq!(scheme, transport(self.cmd, self.index));
        assert!(peer.ip().is_loopback());
        assert_eq!(identity, Some(node(self.index - 1)));
        assert_eq!(frame.rule_id, RULE);
        assert_eq!(frame.cmd, self.cmd);
        assert_eq!(
            frame.flags,
            if self.proxy {
                relvo_transport::frame::FLAG_PROXY_PROTO
            } else {
                0
            }
        );
        assert_eq!(frame.target, format!("{HOST}:{}", self.port));
        if self.cmd == FrameCmd::UdpStream {
            assert!(frame.plan.is_none());
            assert_eq!(frame.hop_ttl, DEFAULT_HOP_TTL - self.index);
        } else {
            assert_eq!(frame.plan, Some(PLAN));
            assert_eq!(frame.hop_ttl, self.remaining);
        }
    }
}

fn transport(cmd: FrameCmd, index: u8) -> &'static str {
    if cmd == FrameCmd::UdpMux && index == 2 {
        "wss"
    } else {
        "tls"
    }
}

impl TunnelPolicy for Policy {
    fn route_stage(&self, rule: Uuid) -> Option<Stage> {
        (rule == RULE && self.cmd != FrameCmd::UdpStream).then_some(Stage {
            plan: PLAN,
            remaining: self.remaining,
        })
    }

    fn allow_udp_mux(
        &self,
        scheme: &str,
        peer: SocketAddr,
        predecessor: Uuid,
        frame: &RvFrameHeader,
    ) -> bool {
        if self.cmd != FrameCmd::UdpMux {
            return false;
        }
        self.verify(scheme, peer, Some(predecessor), frame);
        true
    }

    fn relay_on(
        &self,
        scheme: &str,
        peer: SocketAddr,
        identity: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        self.verify(scheme, peer, identity, frame);
        let Action::Relay(endpoint) = &self.action else {
            panic!("unexpected relay")
        };
        Some((node(self.index + 1), endpoint))
    }

    fn egress_on(
        &self,
        scheme: &str,
        peer: SocketAddr,
        identity: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        self.verify(scheme, peer, identity, frame);
        let Action::Egress(egress) = &self.action else {
            panic!("early egress")
        };
        Some(egress)
    }
}

/// Simulate a third-party TCP forwarder on the last segment. It has no TLS
/// credentials. A direct dial of the logical endpoint leaves this task waiting.
async fn via(destination: SocketAddr, tasks: &mut JoinSet<()>) -> String {
    let listener = TcpListener::bind(BIND).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tasks.spawn(async move {
        let (mut ingress, _) = listener.accept().await.unwrap();
        let mut egress = TcpStream::connect(destination).await.unwrap();
        ingress.set_nodelay(true).unwrap();
        egress.set_nodelay(true).unwrap();
        let (tx, rx) = copy_bidirectional(&mut ingress, &mut egress).await.unwrap();
        assert!(tx > 0 && rx > 0, "no bidirectional traffic on via_endpoint");
    });
    addr.to_string()
}

fn ingress_hop(action: Action, cmd: FrameCmd, segments: u8) -> ResolvedHop {
    let Action::Relay(endpoint) = action else {
        panic!("a tunnel must have a first hop");
    };
    let mut pro_extensions = HashMap::new();
    if cmd == FrameCmd::UdpStream {
        assert_eq!(segments, 1);
    } else {
        let stage = Stage {
            plan: PLAN,
            remaining: segments,
        };
        pro_extensions.insert(CAPABILITY.into(), stage.encode().into());
    }
    ResolvedHop {
        hop_index: 0,
        node_id: node(1),
        scheme: endpoint.scheme,
        endpoint: endpoint.endpoint,
        via_endpoint: endpoint.via_endpoint,
        server_name: endpoint.server_name,
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions,
    }
}

fn egress(target: TargetEndpoint, mode: OutboundProxyProto) -> Action {
    Action::Egress(Box::new(EgressPolicy {
        rule: EgressRulePolicy {
            rule_id: RULE.to_string(),
            outbound_proxy_proto: mode.into(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            ..Default::default()
        },
        target,
        egress_bind_ip: None,
        proxy: (mode != OutboundProxyProto::Off).then_some(relvo_core::tunnel_server::ShouldSendPp),
    }))
}

fn observe(
    server: TunnelServerModule,
    meter: &Arc<RuleMetrics>,
    paced: bool,
) -> TunnelServerModule {
    let meter = meter.clone();
    let server = server.with_metrics_for(Some(Arc::new(move |id| {
        assert_eq!(id, RULE);
        meter.clone()
    })));
    if paced {
        // Split RV length prefixes and payloads across short paced writes.
        server.with_rate_buckets(Some(Arc::new(RateBuckets::new(1_000_000, 1_000_000, 1))))
    } else {
        server
    }
}

pub struct Chain {
    pub ingress: SocketAddr,
    pub manager: RuleManager,
    pub meters: Vec<Arc<RuleMetrics>>,
    pub tasks: JoinSet<()>,
    first: ResolvedHop,
}

impl Chain {
    pub async fn start(dns: &Dns, segments: u8, cmd: FrameCmd, port: u16, blocked: bool) -> Self {
        Self::with_proxy(dns, segments, cmd, port, blocked, OutboundProxyProto::Off).await
    }

    pub async fn with_proxy(
        dns: &Dns,
        segments: u8,
        cmd: FrameCmd,
        port: u16,
        blocked: bool,
        mode: OutboundProxyProto,
    ) -> Self {
        let registry = certificates();
        let meters: Vec<_> = (0..=segments)
            .map(|_| Arc::new(RuleMetrics::default()))
            .collect();
        let target = TargetEndpoint {
            host: HOST.into(),
            port,
            weight: 1,
            dns_policy: DnsPolicy::Ipv4Only,
            // The namespace fixture uses a LAN-gated benchmark address.
            allow_private_lan: true,
        };
        let mut action = egress(target.clone(), mode);
        let mut tasks = JoinSet::new();
        // Bind from the destination back to ingress, so every relay authorizes
        // the next listener's actual ephemeral address and optional via socket.
        for index in (1..=segments).rev() {
            let last = index == segments;
            let policy = Policy {
                index,
                remaining: segments - index,
                cmd,
                port,
                action,
                proxy: mode != OutboundProxyProto::Off,
            };
            let server = TunnelServerModule::new(
                registry(index),
                dns.resolver(last),
                Arc::new(policy),
                None,
            );
            let mut server = observe(server, &meters[usize::from(index)], index == 2);
            if last && cmd == FrameCmd::UdpStream {
                // Bound the egress reply window after the ingress pump closes.
                server = server.with_idle_timeout(Some(Duration::from_secs(1)));
            }
            let config = ListenerConfig {
                scheme: transport(cmd, index).into(),
                listen_addr: BIND.parse().unwrap(),
                tls_server_name: Some(name(index)),
                pro_extensions: HashMap::new(),
            };
            let listener = server.listen(&config).await.unwrap();
            let TunnelListener::Transport(bound) = &listener else {
                panic!("expected mTLS listener")
            };
            let addr = bound.local_addr().unwrap();
            let endpoint = TunnelEndpoint {
                scheme: config.scheme,
                endpoint: addr.to_string(),
                via_endpoint: if last {
                    Some(via(addr, &mut tasks).await)
                } else {
                    None
                },
                server_name: config.tls_server_name,
                pinned_spki_sha256: None,
                auth_credential: None,
                pro_extensions: HashMap::new(),
            };
            tasks.spawn(async move {
                let result = server.accept(&listener).await.unwrap().await.unwrap();
                if last && blocked {
                    assert!(
                        matches!(&result, Err(CoreError::BlockedTarget(reason)) if reason.contains("SSRF")),
                        "unexpected egress result {result:?}"
                    );
                } else {
                    result.unwrap_or_else(|error| panic!("hop {index} failed: {error}"));
                }
            });
            action = Action::Relay(endpoint);
        }
        let first = ingress_hop(action, cmd, segments);
        let ids = vec![first.node_id];
        let mut manager = RuleManager::new(Runtime {
            local_node: node(0),
            routes: HashMap::from([(RULE, vec![first.clone()])]),
            transports: Arc::new(registry(0)),
            dns: Arc::new(dns.resolver(false)),
            pipes: Arc::new(PipePool::new(1, 4096)),
            udp_workers: NonZeroUsize::MIN,
            udp_capacity: NonZeroUsize::new(8).unwrap(),
            udp_idle_secs: NonZeroU64::new(30).unwrap(),
        });
        if cmd == FrameCmd::UdpMux {
            manager = manager.with_udp_mux_rules([RULE]);
        }
        let ingress = bind_ingress(&mut manager, cmd, ids, target, &meters[0], mode).await;
        Self {
            ingress,
            manager,
            meters,
            tasks,
            first,
        }
    }
}

pub(super) async fn bind_ingress(
    manager: &mut RuleManager,
    cmd: FrameCmd,
    hops: Vec<Uuid>,
    target: TargetEndpoint,
    meter: &Arc<RuleMetrics>,
    mode: OutboundProxyProto,
) -> SocketAddr {
    // RuleManager requires a non-zero listen port. Retry only if the ephemeral
    // port was taken between dropping the reservation and applying the rule.
    for _ in 0..4 {
        let addr = match cmd {
            FrameCmd::TcpConnect => TcpListener::bind(BIND).await.unwrap().local_addr().unwrap(),
            FrameCmd::UdpStream | FrameCmd::UdpMux => {
                UdpSocket::bind(BIND).await.unwrap().local_addr().unwrap()
            }
            _ => panic!("expected a forwarding command"),
        };
        let mut rule = publication(addr, cmd, hops.clone(), target.clone(), meter);
        if mode != OutboundProxyProto::Off {
            enable_proxy(&mut rule, mode);
        }
        match manager.apply(&[Arc::new(rule)]).await {
            Ok(()) => return addr,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("applying static mTLS route failed: {e}"),
        }
    }
    panic!("failed to reserve an ingress port")
}

fn enable_proxy(rule: &mut Rule, mode: OutboundProxyProto) {
    let trusted = vec!["127.0.0.1/32".parse().unwrap()];
    rule.guard = Arc::new(GuardModule::new(
        SourceIpPolicy::parse(&["192.0.2.0/24", "2001:db8::/32"], &[]).unwrap(),
        None,
    ));
    if rule.protocol == Protocol::Tcp {
        rule.tcp.proxy_mode = ProxyProtoMode::AutoAccept;
        rule.tcp.trusted_proxies = trusted;
        rule.tcp.outbound_proxy_mode = match mode {
            OutboundProxyProto::V1 => ProxyProtoMode::V1Only,
            OutboundProxyProto::V2 => ProxyProtoMode::V2Only,
            _ => panic!("explicit output version required"),
        };
    } else {
        assert_eq!(mode, OutboundProxyProto::V2);
        rule.udp_proxy.trusted_proxies = Some(trusted);
        rule.udp_proxy.send_v2 = true;
    }
}

fn publication(
    addr: SocketAddr,
    cmd: FrameCmd,
    hops: Vec<Uuid>,
    target: TargetEndpoint,
    meter: &Arc<RuleMetrics>,
) -> Rule {
    Rule {
        version: 1,
        listen_ip: addr.ip(),
        ports: addr.port()..=addr.port(),
        mapping: PortMapMode::PortToPort,
        protocol: if cmd == FrameCmd::TcpConnect {
            Protocol::Tcp
        } else {
            Protocol::Udp
        },
        cutoff: CutoffMode::KeepExisting,
        hops,
        target,
        guard: Arc::new(GuardModule::default()),
        tcp: TcpConfig {
            rule_id: RULE,
            metrics: Some(meter.clone()),
            ..TcpConfig::default()
        },
        udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
        udp_idle_override: (cmd == FrameCmd::UdpMux).then_some(Duration::from_secs(1)),
    }
}

pub(super) async fn replace_target(
    manager: &mut RuleManager,
    addr: SocketAddr,
    meter: &Arc<RuleMetrics>,
) {
    let target = TargetEndpoint {
        host: "different.invalid".into(),
        port: 5353,
        weight: 1,
        dns_policy: DnsPolicy::Ipv4Only,
        allow_private_lan: false,
    };
    let mut replacement = publication(addr, FrameCmd::UdpMux, vec![node(1)], target, meter);
    replacement.version = 2;
    manager.apply(&[Arc::new(replacement)]).await.unwrap();
    assert_eq!(manager.version(RULE), Some(2));
}

async fn datagram(client: &UdpSocket, target: &UdpSocket, data: &[u8]) -> SocketAddr {
    let mut packet = [0; 128];
    client.send(data).await.unwrap();
    let (count, peer) = target.recv_from(&mut packet).await.unwrap();
    assert_eq!(&packet[..count], data);
    target.send_to(data, peer).await.unwrap();
    let reply = client.recv(&mut packet).await.unwrap();
    assert_eq!(&packet[..reply], data);
    peer
}

fn udp_listener_queues(port: u16) -> HashMap<u64, u32> {
    let address = format!("{:08X}:{port:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
    std::fs::read_to_string("/proc/self/net/udp")
        .unwrap()
        .lines()
        .filter_map(|row| {
            let mut fields = row.split_whitespace();
            if fields.nth(1)? != address {
                return None;
            }
            let (_, rx) = fields.nth(2)?.split_once(':')?;
            let inode = fields.nth(4)?.parse().unwrap();
            Some((inode, u32::from_str_radix(rx, 16).unwrap()))
        })
        .collect()
}

async fn exercise_udp_drain(
    client: &UdpSocket,
    direct: &UdpSocket,
    peer: SocketAddr,
    queues: usize,
) {
    let ingress = client.peer_addr().unwrap();
    let waiting = UdpSocket::bind(BIND).await.unwrap();
    waiting.send_to(b"waiting", ingress).await.unwrap();
    direct.send_to(b"draining", peer).await.unwrap();
    let mut packet = [0; 32];
    let count = client.recv(&mut packet).await.unwrap();
    assert_eq!(&packet[..count], b"draining");

    // No await on this current-thread runtime until the handover starts.
    // Cover the inherited queue regardless of the kernel's reuseport hash.
    assert!((1..=8).contains(&queues)); // Chain's UDP capacity.
    for _ in 0..32 {
        for _ in 0..queues {
            let sender = std::net::UdpSocket::bind(BIND).unwrap();
            sender.set_nonblocking(true).unwrap();
            sender.send_to(b"waiting", ingress).unwrap();
        }
        let pending = udp_listener_queues(ingress.port());
        if pending.len() == queues && pending.values().all(|&rx| rx > 0) {
            return;
        }
    }
    panic!("waiting clients did not reach all {queues} UDP queues");
}

fn assert_no_pending_datagrams(socket: UdpSocket, target: &str) {
    // The workers have joined. Check the nonblocking socket directly, without
    // relying on a readiness notification or a delay to detect late delivery.
    let result = socket.into_std().unwrap().recv(&mut [0; 32]);
    assert!(
        matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "unexpected datagram at {target} after handover: {result:?}"
    );
}

#[tokio::test]
#[ignore = "requires isolated mtls-chain loopback namespace"]
async fn failed_udp_mode_stage_keeps_direct_sessions_until_successful_handover() {
    udp_mode_handover(false).await;
}

#[tokio::test]
#[ignore = "requires isolated mtls-chain loopback namespace"]
async fn verified_udp_mux_reclaims_draining_direct_listener_after_empty_view() {
    udp_mode_handover(true).await;
}

async fn udp_mode_handover(wait_for_egress: bool) {
    let addr = super::fixture();
    let dns = Dns::bind().await;
    let origin = UdpSocket::bind(BIND).await.unwrap();
    let direct = UdpSocket::bind(BIND).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let exercise = async {
        let mux = FrameCmd::UdpMux;
        let chain = Chain::start(&dns, 1, mux, port, false).await;
        let ingress = chain.ingress;
        let mut manager = chain
            .manager
            .with_udp_mux_rules([])
            .with_automatic_udp_queues(true);
        let client = UdpSocket::bind(BIND).await.unwrap();
        client.connect(ingress).await.unwrap();
        let target = TargetEndpoint {
            host: addr.to_string(),
            port: direct.local_addr().unwrap().port(),
            weight: 1,
            dns_policy: DnsPolicy::Ipv4Only,
            allow_private_lan: true,
        };
        let meter = &chain.meters[0];
        let mut direct_rule = publication(ingress, mux, vec![], target.clone(), meter);
        direct_rule.version = 2;
        // Keep the direct association alive beyond the test deadline.
        direct_rule.udp_idle_override = None;
        let original = Arc::new(direct_rule);
        let no_hops = HashMap::new();
        let keep = HashSet::new();
        let errors = manager
            .apply_verified_view(std::slice::from_ref(&original), &no_hops, &keep)
            .await;
        assert!(errors.is_empty(), "{errors:?}");
        let peer = datagram(&client, &direct, b"direct").await;
        let prior = udp_listener_queues(ingress.port());
        let tunneled = TargetEndpoint {
            host: HOST.into(),
            port,
            ..target
        };
        let mut via = publication(ingress, mux, vec![node(1)], tunneled, meter);
        via.version = 3;
        let via = Arc::new(via);
        if wait_for_egress {
            // The ingress view omits the rule until the exit acknowledges its stage.
            let errors = manager.apply_verified_view(&[], &no_hops, &keep).await;
            assert!(errors.is_empty(), "{errors:?}");
            assert_eq!(manager.version(RULE), None);
            assert_eq!(original.guard.active_connections(), 1);
            exercise_udp_drain(&client, &direct, peer, prior.len()).await;
            manager.set_verified_udp_mux_rules([RULE]);
            let routes = HashMap::from([(RULE, vec![chain.first])]);
            let errors = manager
                .apply_verified_view(&[via], &routes, &HashSet::from([RULE]))
                .await;
            assert!(errors.is_empty(), "{errors:?}");
        } else {
            let blocked = UdpSocket::bind(BIND).await.unwrap();
            let mut conflict = publication(
                blocked.local_addr().unwrap(),
                mux,
                vec![],
                original.target.clone(),
                meter,
            );
            conflict.tcp.rule_id = Uuid::new_v4();
            manager.set_verified_udp_mux_rules([RULE]);
            let err = manager
                .apply(&[via.clone(), Arc::new(conflict)])
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            assert!(manager.serves(&original));
            datagram(&client, &direct, b"rollback").await;
            manager.apply(&[via]).await.unwrap();
        }
        assert_eq!(manager.version(RULE), Some(3));
        assert_eq!(original.guard.active_connections(), 0);
        let current = udp_listener_queues(ingress.port());
        assert_eq!(current.len(), 1);
        assert!(
            current.keys().all(|i| prior.contains_key(i)),
            "UDP listener was rebound"
        );
        direct.send_to(b"stale", peer).await.unwrap();
        datagram(&client, &origin, b"tunneled").await;
        manager.shutdown().await;
        chain.tasks.join_all().await;
        assert_no_pending_datagrams(direct, "direct target");
        assert_no_pending_datagrams(origin, "tunnel target");
        UdpSocket::bind(ingress).await.unwrap();
    };
    tokio::time::timeout(super::WAIT, dns.observe(addr, exercise))
        .await
        .unwrap();
}
