//! Signed data-plane admission contract, exercised through verified full/delta
//! runtime application rather than the legacy ingress-registration test seam.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use relvo_agent::runtime::{AgentRuntime, LinkState, RuntimeConfig};
use relvo_agent::snapshot::canonical::{delta_snapshot_hash, full_snapshot_hash};
use relvo_core::ListenerConfig;
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::TunnelPolicy as _;
use relvo_crypto::ed25519::{SigningKey, generate_keypair, sign};
use relvo_proto::v1::{
    EgressRulePolicy, FullSnapshot, HopSpec, LegRole, PortMapMode, Protocol, RouteLifecycleState,
    RuleDeltaOp, RuleSpec, SignedDeltaBatch, SyncState, TargetSpec, TunnelAssignment, TunnelRole,
    rule_delta_op::Op,
};
use relvo_proto::{SIGNED_TUNNEL_ROLE_CAPABILITY, SIGNED_TUNNEL_UDP_UNAVAILABLE};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{FrameCmd, RvFrameHeader};
use relvo_transport::registry::TransportRegistry;
use uuid::Uuid;

#[path = "signed_tunnel_roles/grants.rs"]
mod grants;

const A: u128 = 1;
const B: u128 = 2;
const RELAY: u128 = 3;
const EXIT: u128 = 4;
const RULE: u128 = 5;
fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}
fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("relvo-role-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn runtime(key: &SigningKey, local: u128, dir: &Path, schemes: &[&str]) -> AgentRuntime {
    let mut cfg = RuntimeConfig::new(id(local), key.verifying_key(), dir.to_owned());
    cfg.tunnel_listens = schemes
        .iter()
        .map(|scheme| ListenerConfig {
            scheme: (*scheme).to_string(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tls_server_name: None,
            pro_extensions: HashMap::new(),
        })
        .collect();
    let mut registry = TransportRegistry::new();
    if schemes.contains(&"wss") {
        use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
        use relvo_crypto::crl::CrlVerifier;
        use relvo_transport::{tls::TlsTransportModule, wss::WssTransportModule};

        let at = SystemTime::now().into();
        let ca = RootCa::generate("signed-role", at).unwrap();
        let cert = ca.issue_node(*id(local).as_bytes(), &[], &[], at).unwrap();
        let policy = MtlsPeerPolicy::new(Arc::new(CrlVerifier::new(key.verifying_key())));
        let tls = TlsTransportModule::new(&policy, &ca.certificate_pem(), &cert).unwrap();
        registry.register_private(tls.clone(), WssTransportModule::new(tls, "/").unwrap());
    }
    assemble(cfg, registry)
}

fn assemble(cfg: RuntimeConfig, registry: TransportRegistry) -> AgentRuntime {
    AgentRuntime::new(
        cfg,
        Arc::new(registry),
        Arc::new(DnsResolver::new().unwrap()),
        Arc::new(PipePool::new(2, 65536)),
        Arc::new(|_| {}),
        Arc::new(LinkState::new()),
    )
    .unwrap()
}

fn rule(local: u128, role: TunnelRole, listen: u16) -> RuleSpec {
    let (index, preds) = match role {
        TunnelRole::Ingress => (None, vec![]),
        TunnelRole::Relay => (Some(0), vec![A, B]),
        TunnelRole::Egress => (Some(0), vec![RELAY]),
        TunnelRole::Unspecified => unreachable!(),
    };
    let mut spec = RuleSpec {
        tunnel_direction: relvo_proto::v1::TunnelDirection::Forward.into(),
        pro_extensions: [(
            relvo_proto::stage::CAPABILITY.into(),
            relvo_proto::stage::Stage {
                plan: [5; 16],
                remaining: match role {
                    TunnelRole::Ingress => 2,
                    TunnelRole::Relay => 1,
                    _ => 0,
                },
            }
            .encode(),
        )]
        .into(),
        rule_id: id(RULE).to_string(),
        version: 1,
        lifecycle_state: RouteLifecycleState::Active.into(),
        protocol: Protocol::Tcp.into(),
        listen_addr: "127.0.0.1".into(),
        listen_port_start: listen.into(),
        listen_port_end: listen.into(),
        port_map_mode: PortMapMode::PortToPort.into(),
        hops: vec![
            HopSpec {
                origin: relvo_proto::v1::NodeOrigin::Local.into(),
                hop_index: 0,
                node_id: id(RELAY).to_string(),
                scheme: "tls".into(),
                endpoint: "relay.example.test:443".into(),
                ..Default::default()
            },
            HopSpec {
                origin: relvo_proto::v1::NodeOrigin::Local.into(),
                hop_index: 1,
                node_id: id(EXIT).to_string(),
                scheme: "wss".into(),
                endpoint: "exit.example.test:443".into(),
                ..Default::default()
            },
        ],
        targets: vec![TargetSpec {
            host: "app.example.test".into(),
            port: 8443,
            ..Default::default()
        }],
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: id(local).to_string(),
            role: role.into(),
            hop_index: index,
            predecessor_node_ids: preds.into_iter().map(|n| id(n).to_string()).collect(),
        }),
        ..Default::default()
    };
    match role {
        TunnelRole::Ingress => spec.hops.truncate(1),
        TunnelRole::Egress => {
            spec.hops.remove(0);
            spec.hops[0].hop_index = 0;
        }
        _ => {}
    }
    spec
}
fn full(key: &SigningKey, rule: RuleSpec, with_egress: bool) -> FullSnapshot {
    let mut f = FullSnapshot {
        cluster_epoch: "signed-role-tests".into(),
        config_version: rule.version,
        issued_at_unix: now(),
        required_extensions: vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into()],
        egress_policies: if with_egress {
            vec![EgressRulePolicy {
                rule_id: rule.rule_id.clone(),
                version: rule.version,
                lifecycle_state: rule.lifecycle_state,
                ..Default::default()
            }]
        } else {
            vec![]
        },
        rules: vec![rule],
        ..Default::default()
    };
    if f.rules[0]
        .pro_extensions
        .contains_key(relvo_proto::stage::CAPABILITY)
    {
        f.required_extensions
            .push(relvo_proto::stage::CAPABILITY.into());
    }
    f.snapshot_hash = full_snapshot_hash(&f).to_vec();
    f.panel_signature = sign(key, &f.snapshot_hash).to_vec();
    f
}
fn delta(key: &SigningKey, base: u64, op: RuleDeltaOp) -> SignedDeltaBatch {
    let mut d = SignedDeltaBatch {
        cluster_epoch: "signed-role-tests".into(),
        base_version: base,
        target_version: base + 1,
        ops: vec![op],
        required_extensions: vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into()],
        issued_at_unix: now(),
        ..Default::default()
    };
    if matches!(d.ops[0].op.as_ref(),Some(Op::Rule(r)) if r.pro_extensions.contains_key(relvo_proto::stage::CAPABILITY))
    {
        d.required_extensions
            .push(relvo_proto::stage::CAPABILITY.into());
    }
    d.snapshot_hash = delta_snapshot_hash(&d).to_vec();
    d.panel_signature = sign(key, &d.snapshot_hash).to_vec();
    d
}
fn frame(relay: bool) -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        // Direct policy calls observe the TTL after dispatch consumed this edge.
        hop_ttl: u8::from(relay),
        rule_id: id(RULE),
        cmd: FrameCmd::TcpConnect,
        plan: Some([5; 16]),
        target: "app.example.test:8443".into(),
        grant: None,
    }
}

#[tokio::test]
async fn relay_requires_the_signed_plan_position_and_named_predecessors() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = runtime(&key, RELAY, &dir.0, &["tls"]);
    let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listen.local_addr().unwrap().port(); // Remains busy, deliberately.
    let spec = rule(RELAY, TunnelRole::Relay, port);
    let r = node
        .apply_full_snapshot(&full(&key, spec, false), now())
        .await
        .unwrap();
    assert_eq!(r.statuses[0].sync_state, i32::from(SyncState::Applied));
    assert_eq!(r.statuses[0].actual_listen_port, 0);
    assert_eq!(
        r.generation.rule_leg_role(id(RULE), id(RELAY)),
        i32::from(LegRole::Relay)
    );
    let p = node.tunnel_policy_for(&r.generation);
    let peer: SocketAddr = "127.0.0.1:1001".parse().unwrap();
    let f = frame(true);
    for sender in [A, B] {
        assert_eq!(
            p.relay_on("tls", peer, Some(id(sender)), &f).unwrap().0,
            id(EXIT)
        );
    }
    assert!(p.relay_on("wss", peer, Some(id(A)), &f).is_none());
    assert!(p.relay_on("tls", peer, None, &f).is_none());
    assert!(
        p.relay(peer, Some(id(A)), &f).is_none(),
        "missing local listener scope"
    );
    assert!(p.relay_on("tls", peer, Some(id(EXIT)), &f).is_none());
    assert!(
        p.egress_on("tls", peer, Some(id(A)), &frame(false))
            .is_none()
    );
    let mut other = f.clone();
    other.plan = None;
    assert!(p.relay_on("tls", peer, Some(id(A)), &other).is_none());
    other = f.clone();
    other.plan = Some([6; 16]);
    assert!(p.relay_on("tls", peer, Some(id(A)), &other).is_none());
    other = f.clone();
    other.hop_ttl = 0;
    assert!(p.relay_on("tls", peer, Some(id(A)), &other).is_none());
    other = f.clone();
    other.target = "app.example.test:8444".into();
    assert!(p.relay_on("tls", peer, Some(id(A)), &other).is_none());
    for cmd in [
        FrameCmd::UdpStream,
        FrameCmd::DiagEcho,
        FrameCmd::DiagThroughput,
    ] {
        other = f.clone();
        other.cmd = cmd;
        assert!(p.relay_on("tls", peer, Some(id(A)), &other).is_none());
    }
    node.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn final_receiving_hop_binds_authorized_target_mapping_and_actual_transport() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = runtime(&key, EXIT, &dir.0, &["wss"]);
    let mut spec = rule(EXIT, TunnelRole::Egress, 1080);
    spec.listen_port_end = 1082;
    spec.port_map_mode = PortMapMode::Range1To1.into();
    let r = node
        .apply_full_snapshot(&full(&key, spec, true), now())
        .await
        .unwrap();
    assert_eq!(
        r.statuses[0].sync_state,
        i32::from(SyncState::Applied),
        "{:?}",
        r.statuses[0].error
    );
    assert_eq!(r.statuses[0].actual_listen_port, 0);
    assert_eq!(
        r.generation.rule_leg_role(id(RULE), id(EXIT)),
        i32::from(LegRole::Egress)
    );
    let p = node.tunnel_policy_for(&r.generation);
    let peer = "127.0.0.1:1001".parse().unwrap();
    let f = frame(false);
    for port in 8443..=8445 {
        let mut request = f.clone();
        request.target = format!("app.example.test:{port}");
        assert_eq!(
            p.egress_on("wss", peer, Some(id(RELAY)), &request)
                .unwrap()
                .target
                .port,
            port
        );
    }
    assert!(p.egress_on("tls", peer, Some(id(RELAY)), &f).is_none());
    assert!(p.egress_on("wss", peer, Some(id(A)), &f).is_none());
    assert!(p.egress_on("wss", peer, None, &f).is_none());
    assert!(p.egress(peer, Some(id(RELAY)), &f).is_none());
    assert!(
        p.egress_on("wss", peer, Some(id(RELAY)), &frame(true))
            .is_none()
    );
    let mut other = f;
    other.target = "app.example.test:8446".into();
    assert!(p.egress_on("wss", peer, Some(id(RELAY)), &other).is_none());
    node.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn a_capability_name_alone_cannot_enable_a_listener_or_select_an_exit() {
    let key = generate_keypair().unwrap();
    for (scheme, capability) in [
        ("fixture_stream", "fixture_stream"),
        ("tls", "relvo.test-policy.v1"),
    ] {
        let dir = Temp::new();
        let mut cfg = RuntimeConfig::new(id(A), key.verifying_key(), dir.0.clone());
        cfg.known_extensions.insert(capability.into());
        cfg.selector_factory = Some(Arc::new(|decision| Arc::new(decision.clone())));
        let mut node = assemble(cfg, TransportRegistry::new());
        let port = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut spec = rule(A, TunnelRole::Ingress, port);
        spec.pro_extensions.clear();
        let hop = &mut spec.hops[0];
        hop.scheme = scheme.into();
        hop.origin = relvo_proto::v1::NodeOrigin::Local.into();
        hop.server_name = relvo_crypto::ca::node_dns_name(*id(RELAY).as_bytes());
        hop.pro_extensions.insert(capability.into(), b"1".to_vec());
        let mut snapshot = full(&key, spec, false);
        snapshot.required_extensions.push(capability.into());
        snapshot.snapshot_hash = full_snapshot_hash(&snapshot).to_vec();
        snapshot.panel_signature = sign(&key, &snapshot.snapshot_hash).to_vec();
        let result = node.apply_full_snapshot(&snapshot, now()).await.unwrap();
        assert_eq!(result.statuses[0].sync_state, i32::from(SyncState::Failed));
        assert_eq!(result.statuses[0].actual_listen_port, 0);
        node.shutdown_and_flush().await.unwrap();
    }
}

#[tokio::test]
async fn recipient_and_listener_mismatch_report_failed_without_binding_user_socket() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = runtime(&key, A, &dir.0, &["wss"]);
    let spec = rule(RELAY, TunnelRole::Relay, 1080);
    let first = node
        .apply_full_snapshot(&full(&key, spec.clone(), false), now())
        .await
        .unwrap();
    assert_eq!(first.statuses[0].sync_state, i32::from(SyncState::Failed));
    assert_eq!(first.statuses[0].actual_listen_port, 0);
    assert_eq!(
        node.tunnel_policy_for(&first.generation)
            .relay_entry_count(),
        0
    );
    let other = Temp::new();
    let mut relay = runtime(&key, RELAY, &other.0, &["wss"]);
    let second = relay
        .apply_full_snapshot(&full(&key, spec, false), now())
        .await
        .unwrap();
    assert_eq!(second.statuses[0].sync_state, i32::from(SyncState::Failed));
    assert_eq!(second.statuses[0].actual_listen_port, 0);
    assert_eq!(
        relay
            .tunnel_policy_for(&second.generation)
            .relay_entry_count(),
        0
    );
    node.shutdown_and_flush().await.unwrap();
    relay.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn signed_delta_replaces_receiver_allowlist_across_restart_and_deletion() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = runtime(&key, RELAY, &dir.0, &["tls"]);
    let mut spec = rule(RELAY, TunnelRole::Relay, 1080);
    let first = node
        .apply_full_snapshot(&full(&key, spec.clone(), false), now())
        .await
        .unwrap();
    node.persist_report_sync(&first).unwrap();
    spec.version = 2;
    spec.tunnel_assignment
        .as_mut()
        .unwrap()
        .predecessor_node_ids = vec![id(B).to_string()];
    let update = delta(
        &key,
        1,
        RuleDeltaOp {
            op: Some(Op::Rule(spec)),
        },
    );
    let r = node.apply_delta_batch(&update, now()).await.unwrap();
    assert_eq!(r.statuses[0].sync_state, i32::from(SyncState::Applied));
    node.persist_report_sync(&r).unwrap();
    node.shutdown_and_flush().await.unwrap();
    drop(node);
    let mut resumed = runtime(&key, RELAY, &dir.0, &["tls"]);
    let outcomes = resumed.start().await.unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].actual_listen_port, 0);
    let generation = resumed.current_snapshot().unwrap();
    assert_eq!(generation.config_version, 2);
    let policy = resumed.tunnel_policy_for(&generation);
    let peer = "127.0.0.1:1001".parse().unwrap();
    assert!(
        policy
            .relay_on("tls", peer, Some(id(A)), &frame(true))
            .is_none()
    );
    assert!(
        policy
            .relay_on("tls", peer, Some(id(B)), &frame(true))
            .is_some()
    );
    let deleted = delta(
        &key,
        2,
        RuleDeltaOp {
            op: Some(Op::DeleteRule(id(RULE).to_string())),
        },
    );
    let r = resumed.apply_delta_batch(&deleted, now()).await.unwrap();
    assert_eq!(
        r.statuses,
        [] as [relvo_proto::v1::RouteNodeStatusReport; 0]
    );
    assert_eq!(
        resumed.tunnel_policy_for(&r.generation).relay_entry_count(),
        0
    );
    resumed.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn signed_v1_never_stages_udp_listeners_or_receiving_roles() {
    let key = generate_keypair().unwrap();
    for (local, role, scheme) in [
        (A, TunnelRole::Ingress, "tls"),
        (RELAY, TunnelRole::Relay, "tls"),
        (EXIT, TunnelRole::Egress, "wss"),
    ] {
        let dir = Temp::new();
        let mut agent = runtime(&key, local, &dir.0, &[scheme]);
        let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        for (revision, protocol) in [(1, Protocol::Udp), (2, Protocol::TcpUdp)] {
            let mut row = rule(local, role, port);
            row.version = revision;
            row.protocol = protocol.into();
            let report = agent
                .apply_full_snapshot(&full(&key, row, role == TunnelRole::Egress), now())
                .await
                .unwrap();
            let [status] = report.statuses.as_slice() else {
                panic!("missing status")
            };
            assert_eq!(status.sync_state, i32::from(SyncState::Failed));
            assert_eq!(status.actual_listen_port, 0);
            let error = status.error.as_ref().unwrap();
            assert_eq!(error.code, "apply_failed");
            assert_eq!(error.message, SIGNED_TUNNEL_UDP_UNAVAILABLE);
            let policy = agent.tunnel_policy_for(&report.generation);
            assert_eq!(policy.relay_entry_count(), 0);
            assert_eq!(policy.egress_entry_count(), 0);

            // Independent socket availability checks catch partial TCP/UDP installs.
            let _udp = tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .unwrap();
            let _tcp = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .unwrap();
        }
        agent.shutdown_and_flush().await.unwrap();
    }
}

#[tokio::test]
async fn signed_v1_dual_delta_retracts_old_tcp_role_instead_of_partial_downgrade() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut relay = runtime(&key, RELAY, &dir.0, &["tls"]);
    let mut row = rule(RELAY, TunnelRole::Relay, 18008);
    let active = relay
        .apply_full_snapshot(&full(&key, row.clone(), false), now())
        .await
        .unwrap();
    let sender = "127.0.0.1:20".parse().unwrap();
    assert_eq!(
        relay
            .tunnel_policy_for(&active.generation)
            .relay_on("tls", sender, Some(id(A)), &frame(true))
            .unwrap()
            .0,
        id(EXIT),
    );
    row.version = 2;
    row.protocol = Protocol::TcpUdp.into();
    let op = RuleDeltaOp {
        op: Some(Op::Rule(row)),
    };
    let report = relay
        .apply_delta_batch(&delta(&key, 1, op), now())
        .await
        .unwrap();
    assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
    assert_eq!(
        report.statuses[0].error.as_ref().unwrap().message,
        SIGNED_TUNNEL_UDP_UNAVAILABLE
    );
    assert!(
        relay
            .tunnel_policy_for(&report.generation)
            .relay_on("tls", sender, Some(id(A)), &frame(true))
            .is_none()
    );
    relay.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn signed_udp_requires_an_authenticated_marker_and_never_inherits_tcp_permissions() {
    use relvo_proto::SIGNED_UDP_MUX_CAPABILITY;
    let key = generate_keypair().unwrap();
    let peer = "127.0.0.1:0".parse().unwrap();
    for (node, role, scheme, sender) in [
        (RELAY, TunnelRole::Relay, "tls", A),
        (EXIT, TunnelRole::Egress, "wss", RELAY),
    ] {
        let dir = Temp::new();
        let mut agent = runtime(&key, node, &dir.0, &[scheme]);
        let mut row = rule(node, role, 18008);
        let mut packet = frame(node == RELAY);
        packet.cmd = FrameCmd::UdpMux;
        let old = agent
            .apply_full_snapshot(&full(&key, row.clone(), node == EXIT), now())
            .await
            .unwrap();
        let policy = agent.tunnel_policy_for(&old.generation);
        assert!(!policy.allow_udp_mux(scheme, peer, id(sender), &packet));
        row.version = 2;
        row.protocol = Protocol::Udp.into();
        row.pro_extensions
            .insert(SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec());
        let mut marked = full(&key, row, node == EXIT);
        assert!(
            agent.apply_full_snapshot(&marked, now()).await.is_err(),
            "required extension missing"
        );
        marked
            .required_extensions
            .push(SIGNED_UDP_MUX_CAPABILITY.into());
        marked.snapshot_hash = full_snapshot_hash(&marked).to_vec();
        assert!(
            agent.apply_full_snapshot(&marked, now()).await.is_err(),
            "old signature cannot authorize the marker"
        );
        marked.panel_signature = sign(&key, &marked.snapshot_hash).to_vec();
        let installed = agent.apply_full_snapshot(&marked, now()).await.unwrap();
        assert_eq!(
            installed.statuses[0].sync_state,
            i32::from(SyncState::Applied),
            "{:?}",
            installed.statuses[0].error
        );
        let policy = agent.tunnel_policy_for(&installed.generation);
        assert!(policy.allow_udp_mux(scheme, peer, id(sender), &packet));
        assert!(!policy.allow_udp_mux(scheme, peer, id(EXIT), &packet));
        assert!(!policy.allow_udp_mux("raw", peer, id(sender), &packet));
        let mut different = packet.clone();
        different.target = "other.example:80".into();
        assert!(!policy.allow_udp_mux(scheme, peer, id(sender), &different));
        for denied in [FrameCmd::UdpStream, FrameCmd::TcpConnect] {
            packet.cmd = denied;
            assert!(
                policy
                    .relay_on(scheme, peer, Some(id(sender)), &packet)
                    .is_none()
            );
            assert!(
                policy
                    .egress_on(scheme, peer, Some(id(sender)), &packet)
                    .is_none()
            );
        }
        agent.shutdown_and_flush().await.unwrap();
    }
}
