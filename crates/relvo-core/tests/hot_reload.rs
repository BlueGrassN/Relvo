//! E2E-13: reconfiguring one TCP rule preserves traffic on an independent rule.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use relvo_core::dns::DnsResolver;
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::GuardModule;
use relvo_core::tcp::TcpConfig;
use relvo_core::{ResolvedHop, TargetEndpoint};
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::frame::read_header;
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

const A: Uuid = Uuid::from_u128(1);
const B: Uuid = Uuid::from_u128(2);
const CONFLICT: Uuid = Uuid::from_u128(3);

async fn listener() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

fn manager(raw_peer: SocketAddr) -> RuleManager {
    let mut transports = TransportRegistry::new();
    transports.register(Arc::new(RawTransportModule));
    let hop = ResolvedHop {
        hop_index: 0,
        node_id: Uuid::nil(),
        scheme: "raw".into(),
        endpoint: raw_peer.to_string(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: HashMap::new(),
    };
    RuleManager::new(Runtime {
        local_node: Uuid::from_u128(5),
        routes: [A, B, CONFLICT]
            .map(|id| (id, vec![hop.clone()]))
            .into_iter()
            .collect(),
        transports: Arc::new(transports),
        dns: Arc::new(DnsResolver::new().unwrap()),
        pipes: Arc::new(PipePool::new(8, 0)),
        udp_workers: NonZeroUsize::MIN,
        udp_capacity: NonZeroUsize::MIN,
        udp_idle_secs: NonZeroU64::MIN,
    })
}

fn rule(id: Uuid, port: u16, version: u64, target: &TcpListener) -> Arc<Rule> {
    let target = target.local_addr().unwrap();
    Arc::new(Rule {
        version,
        listen_ip: Ipv4Addr::LOCALHOST.into(),
        ports: port..=port,
        mapping: PortMapMode::PortToPort,
        protocol: Protocol::Tcp,
        cutoff: CutoffMode::KeepExisting,
        hops: vec![Uuid::nil()],
        target: TargetEndpoint {
            host: target.ip().to_string(),
            port: target.port(),
            dns_policy: DnsPolicy::System,
            weight: 1,
            allow_private_lan: false,
        },
        guard: Arc::new(GuardModule::default()),
        tcp: TcpConfig {
            rule_id: id,
            ..Default::default()
        },
        udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
        udp_idle_override: None,
    })
}

async fn install(
    manager: &mut RuleManager,
    a_target: &TcpListener,
    b_target: &TcpListener,
) -> (Arc<Rule>, Arc<Rule>) {
    for _ in 0..16 {
        // Hold both reservations until the desired set has distinct ingress ports.
        let (a_port, b_port) = (listener().await, listener().await);
        let a = rule(A, a_port.local_addr().unwrap().port(), 1, a_target);
        let b = rule(B, b_port.local_addr().unwrap().port(), 1, b_target);
        drop((a_port, b_port));
        match manager.apply(&[a.clone(), b.clone()]).await {
            Ok(()) => return (a, b),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => (),
            Err(e) => panic!("initial rule apply failed: {e}"),
        }
    }
    panic!("could not acquire two ingress ports in 16 attempts");
}

struct Flow {
    client: TcpStream,
    origin: TcpStream,
}

impl Flow {
    async fn open(
        rule: &Rule,
        hop: &TcpListener,
        expected: &TcpListener,
        relays: &mut JoinSet<io::Result<(u64, u64)>>,
    ) -> Self {
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, *rule.ports.start()))
            .await
            .unwrap();
        let (mut raw, _) = hop.accept().await.unwrap();
        let frame = read_header(&mut raw).await.unwrap();
        assert_eq!(frame.rule_id, rule.tcp.rule_id);
        let target: SocketAddr = frame.target.parse().unwrap();
        // The raw peer only forwards to the expected, test-owned loopback listener.
        assert_eq!(target, expected.local_addr().unwrap());
        let mut upstream = TcpStream::connect(target).await.unwrap();
        let (origin, _) = expected.accept().await.unwrap();
        relays.spawn(async move { copy_bidirectional(&mut raw, &mut upstream).await });
        Self { client, origin }
    }

    async fn send(&mut self, seq: u32) {
        self.client.write_u32(seq).await.unwrap();
        self.origin.write_u32(!seq).await.unwrap();
    }

    async fn receive(&mut self, seq: u32) {
        assert_eq!(self.origin.read_u32().await.unwrap(), seq);
        assert_eq!(self.client.read_u32().await.unwrap(), !seq);
    }

    async fn exchange(&mut self, seq: u32) {
        self.send(seq).await;
        self.receive(seq).await;
    }

    async fn across<T>(&mut self, seq: u32, change: impl Future<Output = T>) -> T {
        self.send(seq).await;
        let (result, ()) = tokio::join!(change, async {
            self.receive(seq).await;
            self.exchange(seq + 1).await;
        });
        self.exchange(seq + 2).await;
        result
    }
}

#[tokio::test]
async fn hot_reload_preserves_independent_tcp_flow() {
    timeout(Duration::from_secs(15), async {
        let hop = listener().await;
        let a_old = listener().await;
        let a_new = listener().await;
        let b_target = listener().await;
        let occupied = listener().await;
        let mut manager = manager(hop.local_addr().unwrap());
        let mut relays = JoinSet::new();
        let (a, b) = install(&mut manager, &a_old, &b_target).await;
        let a_port = *a.ports.start();
        let mut old = Flow::open(&a, &hop, &a_old, &mut relays).await;
        let mut stable = Flow::open(&b, &hop, &b_target, &mut relays).await;
        old.exchange(100).await;
        stable.exchange(0).await;

        let updated = rule(A, a_port, 2, &a_new);
        stable
            .across(1, manager.apply(&[updated.clone(), b.clone()]))
            .await
            .unwrap();
        let mut new = Flow::open(&updated, &hop, &a_new, &mut relays).await;
        new.exchange(200).await;
        old.exchange(101).await;

        // Stage a change back to the original endpoint before the late bind fails.
        let reverted = rule(A, a_port, 3, &a_old);
        let conflict = rule(CONFLICT, occupied.local_addr().unwrap().port(), 1, &a_old);
        let error = stable
            .across(4, manager.apply(&[reverted, b.clone(), conflict]))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        let mut after_failure = Flow::open(&updated, &hop, &a_new, &mut relays).await;
        after_failure.exchange(201).await;

        stable.across(7, manager.apply(&[b])).await.unwrap();
        let closed = TcpStream::connect((Ipv4Addr::LOCALHOST, a_port)).await;
        assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        old.exchange(102).await;
        new.exchange(202).await;
        stable.exchange(10).await;

        drop((old, new, after_failure, stable));
        manager.shutdown().await;
        while let Some(relay) = relays.join_next().await {
            relay.unwrap().unwrap();
        }
    })
    .await
    .expect("hot reload did not complete within 15 seconds");
}
