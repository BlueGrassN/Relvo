use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::GuardModule;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tcp::{TcpConfig, pacing::RateBuckets};
use relvo_core::tunnel_server::{EgressPolicy, TunnelListener, TunnelPolicy, TunnelServerModule};
use relvo_core::{CoreError, ListenerConfig, ResolvedHop, TargetEndpoint, TunnelEndpoint};
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::generate_keypair;
use relvo_proto::v1::{
    CutoffMode, DnsPolicy, EgressRulePolicy, PortMapMode, Protocol, RouteLifecycleState,
};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{DEFAULT_HOP_TTL, FrameCmd, RvFrameHeader};
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use uuid::Uuid;

use super::{BIND, HOST, dns::Dns};

const RULE: Uuid = Uuid::from_u128(8);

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
        assert_eq!(frame.target, format!("{HOST}:{}", self.port));
        assert_eq!(frame.hop_ttl, DEFAULT_HOP_TTL - self.index);
        assert_eq!(frame.remaining_hops.len(), usize::from(self.remaining));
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

fn hop(index: u8, endpoint: &TunnelEndpoint) -> ResolvedHop {
    ResolvedHop {
        hop_index: u32::from(index - 1),
        node_id: node(index),
        scheme: endpoint.scheme.clone(),
        endpoint: endpoint.endpoint.clone(),
        via_endpoint: endpoint.via_endpoint.clone(),
        server_name: endpoint.server_name.clone(),
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: HashMap::new(),
    }
}

fn egress(target: TargetEndpoint) -> Action {
    Action::Egress(Box::new(EgressPolicy {
        rule: EgressRulePolicy {
            rule_id: RULE.to_string(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            ..Default::default()
        },
        target,
        egress_bind_ip: None,
        proxy: None,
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
}

impl Chain {
    pub async fn start(dns: &Dns, segments: u8, cmd: FrameCmd, port: u16, blocked: bool) -> Self {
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
        let mut action = egress(target.clone());
        let mut tasks = JoinSet::new();
        let mut hops = Vec::new();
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
            hops.push(hop(index, &endpoint));
            action = Action::Relay(endpoint);
        }
        hops.reverse();
        let ids = hops.iter().map(|h| h.node_id).collect();
        let mut manager = RuleManager::new(Runtime {
            local_node: node(0),
            routes: HashMap::from([(RULE, hops)]),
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
        let ingress = bind_ingress(&mut manager, cmd, ids, target, &meters[0]).await;
        Self {
            ingress,
            manager,
            meters,
            tasks,
        }
    }
}

async fn bind_ingress(
    manager: &mut RuleManager,
    cmd: FrameCmd,
    hops: Vec<Uuid>,
    target: TargetEndpoint,
    meter: &Arc<RuleMetrics>,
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
        let rule = publication(addr, cmd, hops.clone(), target.clone(), meter);
        match manager.apply(&[Arc::new(rule)]).await {
            Ok(()) => return addr,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("applying static mTLS route failed: {e}"),
        }
    }
    panic!("failed to reserve an ingress port")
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
    segments: u8,
) {
    let target = TargetEndpoint {
        host: "different.invalid".into(),
        port: 5353,
        weight: 1,
        dns_policy: DnsPolicy::Ipv4Only,
        allow_private_lan: false,
    };
    let mut replacement = publication(
        addr,
        FrameCmd::UdpMux,
        (1..=segments).map(node).collect(),
        target,
        meter,
    );
    replacement.version = 2;
    manager.apply(&[Arc::new(replacement)]).await.unwrap();
    assert_eq!(manager.version(RULE), Some(2));
}

async fn datagram(client: &UdpSocket, target: &UdpSocket, data: &[u8]) {
    let mut packet = [0; 128];
    client.send(data).await.unwrap();
    let (count, peer) = target.recv_from(&mut packet).await.unwrap();
    assert_eq!(&packet[..count], data);
    target.send_to(data, peer).await.unwrap();
    let reply = client.recv(&mut packet).await.unwrap();
    assert_eq!(&packet[..reply], data);
}

#[tokio::test]
#[ignore = "requires isolated mtls-chain loopback namespace"]
async fn failed_udp_mode_stage_keeps_direct_sessions_until_successful_handover() {
    use std::collections::HashSet;

    let addr = super::fixture();
    let dns = Dns::bind().await;
    let origin = UdpSocket::bind(BIND).await.unwrap();
    let direct = UdpSocket::bind(BIND).await.unwrap();
    let blocked = UdpSocket::bind(BIND).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let exercise = async {
        let chain = Chain::start(&dns, 1, FrameCmd::UdpMux, port, false).await;
        let mut manager = chain
            .manager
            .with_udp_mux_rules([])
            .with_automatic_udp_queues(true);
        let client = UdpSocket::bind(BIND).await.unwrap();
        client.connect(chain.ingress).await.unwrap();
        let target = TargetEndpoint {
            host: addr.to_string(),
            port: direct.local_addr().unwrap().port(),
            weight: 1,
            dns_policy: DnsPolicy::Ipv4Only,
            allow_private_lan: true,
        };
        let meter = &chain.meters[0];
        let mut direct_rule = publication(
            chain.ingress,
            FrameCmd::UdpMux,
            vec![],
            target.clone(),
            meter,
        );
        direct_rule.version = 2;
        let original = Arc::new(direct_rule);
        let errors = manager
            .apply_verified_view(
                std::slice::from_ref(&original),
                &HashMap::new(),
                &HashSet::new(),
            )
            .await;
        assert!(errors.is_empty());
        datagram(&client, &direct, b"direct").await;
        let mut conflict = publication(
            blocked.local_addr().unwrap(),
            FrameCmd::UdpMux,
            vec![],
            target.clone(),
            meter,
        );
        conflict.tcp.rule_id = Uuid::new_v4();
        let mut via = publication(
            chain.ingress,
            FrameCmd::UdpMux,
            vec![node(1)],
            TargetEndpoint {
                host: HOST.into(),
                port,
                ..target
            },
            meter,
        );
        via.version = 3;
        let via = Arc::new(via);
        manager.set_verified_udp_mux_rules([RULE]);
        let err = manager
            .apply(&[via.clone(), Arc::new(conflict)])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        assert!(manager.serves(&original));
        datagram(&client, &direct, b"rollback").await;
        manager.apply(&[via]).await.unwrap();
        assert_eq!(manager.version(RULE), Some(3));
        datagram(&client, &origin, b"tunneled").await;
        manager.shutdown().await;
        chain.tasks.join_all().await;
        UdpSocket::bind(chain.ingress).await.unwrap();
    };
    tokio::time::timeout(super::WAIT, dns.observe(addr, exercise))
        .await
        .unwrap();
}
