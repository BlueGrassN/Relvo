//! Keep real TCP flows open across signed full and delta changes. Two local
//! mTLS listeners share one egress identity so endpoint changes are observable
//! independently of node identity. Both verify the ingress certificate.
use relvo_agent::conn::now_unix;
use relvo_agent::runtime::{AgentRuntime, LinkState, RuntimeApplyReport, RuntimeConfig};
use relvo_agent::snapshot::canonical::{delta_snapshot_hash, full_snapshot_hash};
use relvo_core::dns::DnsResolver;
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa, node_dns_name};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::{SigningKey, generate_keypair, sign};
use relvo_proto::SIGNED_TUNNEL_ROLE_CAPABILITY;
use relvo_proto::v1::{
    CutoffMode, FullSnapshot, GuardPolicy, HopSpec, PortMapMode, Protocol, RouteLifecycleState,
    RuleDeltaOp, RuleSpec, SignedDeltaBatch, SyncState, TargetSpec, TunnelAssignment, TunnelRole,
    rule_delta_op::Op,
};
use relvo_sys_io::PipePool;
use relvo_transport::frame::read_header;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use relvo_transport::{
    BoxedSessionAcceptor, BoxedStream, ListenerConfig, SessionAcceptor, TransportFactory,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;
use uuid::Uuid;

const INGRESS: Uuid = Uuid::from_u128(1);
const EGRESS: Uuid = Uuid::from_u128(2);
const A: Uuid = Uuid::from_u128(20);
const B: Uuid = Uuid::from_u128(10);
const WAIT: Duration = Duration::from_secs(4);

struct Harness {
    agent: AgentRuntime,
    egress: TlsTransportModule,
    key: SigningKey,
    dir: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let key = generate_keypair().unwrap();
        let dir = std::env::temp_dir().join(format!("relvo-hot-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let now = SystemTime::now().into();
        let ca = RootCa::generate("ingress continuity test CA", now).unwrap();
        let crl = Arc::new(CrlVerifier::new(key.verifying_key()));
        crl.update(&CrlSnapshot::sign(&key, 1, now.timestamp(), &[]).unwrap())
            .unwrap();
        let policy = MtlsPeerPolicy::new(crl);
        let transport = |id: Uuid| {
            let cert = ca.issue_node(id.into_bytes(), &[], &[], now).unwrap();
            TlsTransportModule::new(&policy, &ca.certificate_pem(), &cert).unwrap()
        };
        let ingress = transport(INGRESS);
        let egress = transport(EGRESS);
        let mut registry = TransportRegistry::new();
        registry.register_private(
            ingress.clone(),
            WssTransportModule::new(ingress, "/").unwrap(),
        );
        let agent = AgentRuntime::new(
            RuntimeConfig::new(INGRESS, key.verifying_key(), dir.clone()),
            Arc::new(registry),
            Arc::new(DnsResolver::new().unwrap()),
            Arc::new(PipePool::new(4, 65536)),
            Arc::new(|_| {}),
            Arc::new(LinkState::new()),
        )
        .unwrap();
        Self {
            agent,
            egress,
            key,
            dir,
        }
    }

    async fn peer(&self) -> BoxedSessionAcceptor {
        self.egress
            .listen(&ListenerConfig {
                scheme: "tls".into(),
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                tls_server_name: Some(node_dns_name(EGRESS.into_bytes())),
                pro_extensions: std::collections::HashMap::new(),
            })
            .await
            .unwrap()
    }

    async fn full(
        &mut self,
        epoch: &str,
        version: u64,
        rules: Vec<RuleSpec>,
    ) -> RuntimeApplyReport {
        let now = now_unix();
        let mut msg = FullSnapshot {
            cluster_epoch: epoch.into(),
            config_version: version,
            required_extensions: vec![
                SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
                relvo_proto::stage::CAPABILITY.into(),
            ],
            rules,
            issued_at_unix: now,
            ..Default::default()
        };
        msg.snapshot_hash = full_snapshot_hash(&msg).to_vec();
        msg.panel_signature = sign(&self.key, &msg.snapshot_hash).to_vec();
        let result = self.agent.apply_full_snapshot(&msg, now).await.unwrap();
        self.agent.persist_report_sync(&result).unwrap();
        result
    }

    async fn delta(&mut self, base: u64, spec: RuleSpec) -> RuntimeApplyReport {
        let now = now_unix();
        let mut msg = SignedDeltaBatch {
            cluster_epoch: "e".into(),
            base_version: base,
            target_version: base + 1,
            required_extensions: vec![
                SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
                relvo_proto::stage::CAPABILITY.into(),
            ],
            issued_at_unix: now,
            ops: vec![RuleDeltaOp {
                op: Some(Op::Rule(spec)),
            }],
            ..Default::default()
        };
        msg.snapshot_hash = delta_snapshot_hash(&msg).to_vec();
        msg.panel_signature = sign(&self.key, &msg.snapshot_hash).to_vec();
        self.agent.apply_delta_batch(&msg, now).await.unwrap()
    }

    async fn close(self) {
        let Self { mut agent, dir, .. } = self;
        agent.shutdown_and_flush().await.unwrap();
        drop(agent);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

async fn listen() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap()
}
fn port(listener: &TcpListener) -> u16 {
    listener.local_addr().unwrap().port()
}

fn rule(
    id: Uuid,
    revision: u64,
    at: u16,
    peer: &dyn SessionAcceptor,
    cutoff: CutoffMode,
) -> RuleSpec {
    RuleSpec {
        rule_id: id.to_string(),
        user_id: "owner".into(),
        version: revision,
        protocol: Protocol::Tcp.into(),
        lifecycle_state: RouteLifecycleState::Active.into(),
        listen_addr: "127.0.0.1".into(),
        listen_port_start: at.into(),
        listen_port_end: at.into(),
        port_map_mode: PortMapMode::PortToPort.into(),
        cutoff_mode: cutoff.into(),
        tunnel_direction: relvo_proto::v1::TunnelDirection::Forward.into(),
        pro_extensions: [(
            relvo_proto::stage::CAPABILITY.into(),
            relvo_proto::stage::Stage {
                plan: *id.as_bytes(),
                remaining: 1,
            }
            .encode(),
        )]
        .into(),
        hops: vec![HopSpec {
            origin: relvo_proto::v1::NodeOrigin::Local.into(),
            node_id: EGRESS.to_string(),
            scheme: "tls".into(),
            server_name: node_dns_name(EGRESS.into_bytes()),
            endpoint: peer.local_addr().unwrap().to_string(),
            ..Default::default()
        }],
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: INGRESS.to_string(),
            role: TunnelRole::Ingress.into(),
            hop_index: None,
            predecessor_node_ids: vec![],
        }),
        targets: vec![TargetSpec {
            host: "fixture.example.test".into(),
            port: 443,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn status(result: &RuntimeApplyReport, id: Uuid, revision: u64, state: SyncState, port: u16) {
    let row = result
        .statuses
        .iter()
        .find(|s| s.rule_id == id.to_string())
        .unwrap();
    assert_eq!(
        (row.version, row.sync_state, row.actual_listen_port),
        (revision, state.into(), port.into()),
        "{row:?}"
    );
}

struct Flow {
    client: TcpStream,
    backend: BoxedStream,
}

impl Flow {
    async fn open(at: u16, peer: &dyn SessionAcceptor, id: Uuid) -> Self {
        Self::open_from(at, peer, id, 1).await
    }

    async fn open_from(at: u16, peer: &dyn SessionAcceptor, id: Uuid, source: u8) -> Self {
        let client = connect_from(at, source).await;
        let session = timeout(WAIT, peer.accept_session()).await.unwrap().unwrap();
        let mut backend = timeout(WAIT, session.open_stream()).await.unwrap().unwrap();
        assert_eq!(session.peer_node_id(), Some(INGRESS));
        let frame = timeout(WAIT, read_header(&mut backend))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.rule_id, id);
        assert_eq!(frame.target, "fixture.example.test:443");
        assert_eq!(frame.plan, Some(*id.as_bytes()));
        assert_eq!(frame.hop_ttl, 1);
        let mut flow = Self { client, backend };
        flow.verify(0x31).await;
        flow
    }

    async fn verify(&mut self, byte: u8) {
        timeout(WAIT, async {
            self.client.write_all(&[byte]).await.unwrap();
            assert_eq!(self.backend.read_u8().await.unwrap(), byte);
            self.backend.write_all(&[!byte]).await.unwrap();
            self.backend.flush().await.unwrap();
            assert_eq!(self.client.read_u8().await.unwrap(), !byte);
        })
        .await
        .unwrap();
    }

    async fn closed(&mut self) {
        let res = timeout(WAIT, self.client.read(&mut [0]))
            .await
            .expect("force cutoff must close the held stream");
        assert!(
            matches!(res, Ok(0))
                || res.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        );
    }
}

#[tokio::test]
async fn full_restamp_and_another_routes_hop_changes_do_not_interrupt_a_force_rule() {
    let mut test = Harness::new();
    let (old_peer, new_peer) = (test.peer().await, test.peer().await);
    let (p1, p2) = (listen().await, listen().await);
    let (port_a, port_b) = (port(&p1), port(&p2));
    drop((p1, p2));
    let mut a = rule(A, 9, port_a, old_peer.as_ref(), CutoffMode::ForceTerminate);
    let mut b = rule(B, 8, port_b, old_peer.as_ref(), CutoffMode::KeepExisting);
    let first = test.full("e", 10, vec![a.clone(), b.clone()]).await;
    status(&first, A, 9, SyncState::Applied, port_a);
    status(&first, B, 8, SyncState::Applied, port_b);
    let mut held_a = Flow::open(port_a, old_peer.as_ref(), A).await;
    let mut held_b = Flow::open(port_b, old_peer.as_ref(), B).await;

    a.version = 11; // The panel restamps every row, including force-cutoff rows.
    b.version = 1; // A later signed full may reset the individual row revision.
    b.hops[0].endpoint = new_peer.local_addr().unwrap().to_string();
    let full = test.full("e", 11, vec![a.clone(), b.clone()]).await;
    status(&full, A, 11, SyncState::Applied, port_a);
    status(&full, B, 1, SyncState::Applied, port_b);
    held_a.verify(1).await;
    held_b.verify(2).await;
    let mut newer_b = Flow::open(port_b, new_peer.as_ref(), B).await;

    b.version = 2;
    b.cutoff_mode = CutoffMode::ForceTerminate.into();
    b.hops[0].endpoint = old_peer.local_addr().unwrap().to_string();
    let delta = test.delta(11, b).await;
    status(&delta, B, 2, SyncState::Applied, port_b);
    held_b.closed().await;
    newer_b.closed().await;
    held_a.verify(3).await;
    Flow::open(port_b, old_peer.as_ref(), B)
        .await
        .verify(4)
        .await;

    // Even a byte-identical retained rule must not survive a trust-epoch reset.
    let next_epoch = test.full("next", 1, vec![a]).await;
    status(&next_epoch, A, 11, SyncState::Applied, port_a);
    held_a.closed().await;
    Flow::open(port_a, old_peer.as_ref(), A)
        .await
        .verify(5)
        .await;
    test.close().await;
}

#[tokio::test]
async fn failed_or_withdrawn_rule_never_dislodges_a_healthy_listener() {
    let mut test = Harness::new();
    let peer = test.peer().await;
    let (p1, p2) = (listen().await, listen().await);
    let (port_a, port_b) = (port(&p1), port(&p2));
    drop((p1, p2));
    let mut a = rule(A, 1, port_a, peer.as_ref(), CutoffMode::ForceTerminate);
    let mut b = rule(B, 1, port_b, peer.as_ref(), CutoffMode::KeepExisting);
    test.full("e", 1, vec![a.clone(), b.clone()]).await;
    let mut stable = Flow::open(port_a, peer.as_ref(), A).await;
    let mut withdrawn = Flow::open(port_b, peer.as_ref(), B).await;

    // B has the lower UUID and is encountered first in the signed map. Its bad
    // replacement must neither acquire A's socket nor temporarily omit live A.
    b.listen_port_start = port_a.into();
    b.listen_port_end = port_a.into();
    b.cutoff_mode = CutoffMode::ForceTerminate.into();
    let conflict = test.full("e", 2, vec![a.clone(), b.clone()]).await;
    status(&conflict, A, 1, SyncState::Applied, port_a);
    status(&conflict, B, 1, SyncState::Failed, 0);
    withdrawn.closed().await;
    assert!(TcpStream::connect(("127.0.0.1", port_b)).await.is_err());
    stable.verify(6).await;
    Flow::open(port_a, peer.as_ref(), A).await.verify(7).await;

    // An explicitly changed cutoff on suspension, not the previous rule's
    // cutoff, controls old flows. Graceful removal closes admission only.
    a.cutoff_mode = CutoffMode::KeepExisting.into();
    let keep = test.full("e", 3, vec![a.clone()]).await;
    status(&keep, A, 1, SyncState::Applied, port_a);
    stable.verify(8).await;
    let empty = test.full("e", 4, vec![]).await;
    assert_eq!(
        empty.statuses,
        [] as [relvo_proto::v1::RouteNodeStatusReport; 0],
        "a verified empty view cannot acknowledge any route",
    );
    assert!(TcpStream::connect(("127.0.0.1", port_a)).await.is_err());
    stable.verify(9).await;
    test.full("e", 5, vec![a.clone()]).await;
    let mut active_again = Flow::open(port_a, peer.as_ref(), A).await;
    a.lifecycle_state = RouteLifecycleState::SuspendedQuota.into();
    a.cutoff_mode = CutoffMode::ForceTerminate.into();
    let suspend = test.full("e", 6, vec![a]).await;
    status(&suspend, A, 1, SyncState::Pending, 0);
    active_again.closed().await;
    stable.closed().await; // The prior gracefully detached generation is covered too.
    assert!(TcpStream::connect(("127.0.0.1", port_a)).await.is_err());
    test.close().await;
}

async fn connect_from(port: u16, source: u8) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, source], 0).into()).unwrap();
    timeout(WAIT, socket.connect(([127, 0, 0, 1], port).into()))
        .await
        .unwrap()
        .unwrap()
}

async fn require_budget_denial(port: u16, source: u8) {
    let mut denied = connect_from(port, source).await;
    let res = timeout(WAIT, denied.read(&mut [0]))
        .await
        .expect("over-limit admission should promptly close");
    assert!(
        matches!(res, Ok(0))
            || res.is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset)
    );
}

async fn finish_flow(flow: &mut Flow) {
    flow.client.shutdown().await.unwrap();
    flow.backend.shutdown().await.unwrap();
    timeout(WAIT, async {
        assert_eq!(flow.client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(flow.backend.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn graceful_edits_and_readd_count_existing_streams_until_they_close() {
    let mut test = Harness::new();
    let (old, new) = (test.peer().await, test.peer().await);
    let reserved = listen().await;
    let at = port(&reserved);
    drop(reserved);
    let mut row = rule(A, 1, at, old.as_ref(), CutoffMode::KeepExisting);
    row.guard = Some(GuardPolicy {
        max_concurrent_conns: 1,
        max_concurrent_per_ip: 1,
        ..Default::default()
    });
    test.full("e", 1, vec![row.clone()]).await;
    let mut first = Flow::open(at, old.as_ref(), A).await;
    require_budget_denial(at, 2).await; // Original rule has one global slot.

    row.version = 2;
    row.hops[0].endpoint = new.local_addr().unwrap().to_string();
    row.guard.as_mut().unwrap().max_concurrent_conns = 2;
    let refresh = test.full("e", 2, vec![row.clone()]).await;
    status(&refresh, A, 2, SyncState::Applied, at);
    first.verify(1).await;
    require_budget_denial(at, 1).await; // New policy still sees source 1.
    let mut second = Flow::open_from(at, new.as_ref(), A, 2).await;
    require_budget_denial(at, 3).await; // Two generations, two occupied slots.

    test.full("e", 3, vec![]).await;
    assert!(TcpStream::connect(("127.0.0.1", at)).await.is_err());
    first.verify(2).await;
    second.verify(3).await;
    row.version = 4;
    test.full("e", 4, vec![row.clone()]).await;
    require_budget_denial(at, 3).await;
    finish_flow(&mut first).await;
    let mut third = Flow::open_from(at, new.as_ref(), A, 3).await;
    require_budget_denial(at, 2).await;

    // A trust epoch change cancels the remaining flows and creates a fresh ledger.
    let replaced = test.full("fresh", 1, vec![row]).await;
    status(&replaced, A, 4, SyncState::Applied, at);
    second.closed().await;
    third.closed().await;
    Flow::open_from(at, new.as_ref(), A, 2)
        .await
        .verify(4)
        .await;
    test.close().await;
}
