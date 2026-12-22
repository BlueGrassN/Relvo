//! A signed three-node route forwards over mTLS before and after panel shutdown.
//! Each runtime receives its own signed snapshot. The fixture signals the
//! control-link transition explicitly because these runtimes never dial the panel.
//!
//! A separate test restarts the panel with seeded routes, backfills real WAL
//! reports over the control WebSocket and checks exact billing totals. It uses
//! synthetic per-leg samples to exercise compaction and overlapping hours.
#![allow(clippy::too_many_lines)]
#[path = "common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use relvo_agent::runtime::{AgentRuntime, LinkState, RuntimeConfig};
use relvo_agent::snapshot::canonical::full_snapshot_hash;
use relvo_agent::wal::{TrafficWal, WalConfig};
use relvo_core::ListenerConfig;
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::{TunnelListener, TunnelServerModule};
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa, node_dns_name};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::{SigningKey, VerifyingKey, generate_keypair, sign};
use relvo_proto::SIGNED_TUNNEL_ROLE_CAPABILITY;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    DnsPolicy, EgressRulePolicy, FullSnapshot, HopSpec, LegRole, PortMapMode, Protocol,
    RouteLifecycleState, RuleSpec, SyncState, TargetSpec, TrafficDeltaItem, TunnelAssignment,
    TunnelRole,
};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const EPOCH: &str = "epoch-w4e17";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("free port bind");
    let port = listener.local_addr().expect("free port addr").port();
    drop(listener);
    port
}

/// Core SSRF policy always blocks loopback targets, so the echo
/// *target* is this host's LAN IP (private, allowed with
/// `allow_private_lan`); listeners and the test client stay on
/// loopback. UDP `connect` only selects a route — no traffic sent.
/// (Same trick as `relvo-agent`'s own runtime tests.)
fn local_lan_ip() -> String {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("udp bind");
    socket.connect("8.8.8.8:80").expect("udp route select");
    socket.local_addr().expect("udp addr").ip().to_string()
}

fn sign_full(full: &mut FullSnapshot, key: &SigningKey) {
    full.snapshot_hash = full_snapshot_hash(full).to_vec();
    full.panel_signature = sign(key, &full.snapshot_hash).to_vec();
}

fn chain_rule(
    rule_id: Uuid,
    relay_node: Uuid,
    egress_node: Uuid,
    listen_port: u16,
    relay_port: u16,
    egress_port: u16,
    echo: std::net::SocketAddr,
) -> RuleSpec {
    RuleSpec {
        rule_id: rule_id.to_string(),
        user_id: uid(17_100).to_string(),
        version: 1,
        lifecycle_state: i32::from(RouteLifecycleState::Active),
        protocol: i32::from(Protocol::Tcp),
        listen_addr: "127.0.0.1".to_owned(),
        listen_port_start: u32::from(listen_port),
        listen_port_end: u32::from(listen_port),
        port_map_mode: i32::from(PortMapMode::PortToPort),
        cutoff_mode: i32::from(relvo_proto::v1::CutoffMode::KeepExisting),
        hops: vec![
            HopSpec {
                hop_index: 0,
                node_id: relay_node.to_string(),
                scheme: "tls".to_owned(),
                server_name: node_dns_name(relay_node.into_bytes()),
                endpoint: format!("127.0.0.1:{relay_port}"),
                ..Default::default()
            },
            HopSpec {
                hop_index: 1,
                node_id: egress_node.to_string(),
                scheme: "tls".to_owned(),
                server_name: node_dns_name(egress_node.into_bytes()),
                endpoint: format!("127.0.0.1:{egress_port}"),
                ..Default::default()
            },
        ],
        targets: vec![TargetSpec {
            host: echo.ip().to_string(),
            port: u32::from(echo.port()),
            weight: 1,
            dns_policy: i32::from(DnsPolicy::System),
            allow_private_lan: true,
        }],
        ..Default::default()
    }
}

fn signed_chain_full(
    signing: &SigningKey,
    chain: &RuleSpec,
    ingress: Uuid,
    role: TunnelRole,
) -> FullSnapshot {
    let mut assigned = chain.clone();
    assigned.tunnel_direction = relvo_proto::v1::TunnelDirection::Forward.into();
    let remaining = match role {
        TunnelRole::Ingress => {
            assigned.hops.truncate(1);
            2
        }
        TunnelRole::Relay => 1,
        TunnelRole::Egress => {
            assigned.hops.remove(0);
            assigned.hops[0].hop_index = 0;
            0
        }
        TunnelRole::Unspecified => panic!("missing recipient"),
    };
    for h in &mut assigned.hops {
        h.origin = relvo_proto::v1::NodeOrigin::Local.into();
    }
    assigned.pro_extensions.insert(
        relvo_proto::stage::CAPABILITY.into(),
        relvo_proto::stage::Stage {
            plan: Uuid::parse_str(&chain.rule_id).unwrap().into_bytes(),
            remaining,
        }
        .encode(),
    );
    let relay = &chain.hops[0].node_id;
    let exit = &chain.hops[1].node_id;
    let (recipient_node_id, hop_index, predecessor_node_ids) = match role {
        TunnelRole::Ingress => (ingress.to_string(), None, vec![]),
        TunnelRole::Relay => (relay.clone(), Some(0), vec![ingress.to_string()]),
        TunnelRole::Egress => (exit.clone(), Some(0), vec![relay.clone()]),
        TunnelRole::Unspecified => panic!("an explicit tunnel role is required"),
    };
    assigned.tunnel_assignment = Some(TunnelAssignment {
        recipient_node_id,
        role: role.into(),
        hop_index,
        predecessor_node_ids,
    });
    let mut full = FullSnapshot {
        cluster_epoch: EPOCH.to_owned(),
        config_version: assigned.version,
        required_extensions: vec![
            SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
            relvo_proto::stage::CAPABILITY.into(),
        ],
        egress_policies: if role == TunnelRole::Egress {
            vec![EgressRulePolicy {
                rule_id: assigned.rule_id.clone(),
                version: assigned.version,
                lifecycle_state: assigned.lifecycle_state,
                ..Default::default()
            }]
        } else {
            vec![]
        },
        rules: vec![assigned],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_full(&mut full, signing);
    full
}

/// One test CA and a current signed CRL for the three independent node identities.
fn registries(panel: &SigningKey) -> impl Fn(Uuid) -> TransportRegistry {
    let now = SystemTime::now().into();
    let root = RootCa::generate("offline forwarding test CA", now).unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    crl.update(&CrlSnapshot::sign(panel, 1, now.timestamp(), &[]).unwrap())
        .unwrap();
    let policy = MtlsPeerPolicy::new(crl);
    move |id: Uuid| {
        let cert = root.issue_node(id.into_bytes(), &[], &[], now).unwrap();
        let tls = TlsTransportModule::new(&policy, &root.certificate_pem(), &cert).unwrap();
        let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
        let mut registry = TransportRegistry::new();
        registry.register_private(tls, wss);
        registry
    }
}

fn make_runtime(
    node_id: Uuid,
    verifying: VerifyingKey,
    dir: PathBuf,
    registry: TransportRegistry,
    tunnel_listen: Option<u16>,
) -> AgentRuntime {
    let mut config = RuntimeConfig::new(node_id, verifying, dir);
    if let Some(port) = tunnel_listen {
        config.tunnel_listens = vec![ListenerConfig {
            scheme: "tls".to_owned(),
            listen_addr: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            tls_server_name: None,
            pro_extensions: HashMap::new(),
        }];
    }
    let mut runtime = AgentRuntime::new(
        config,
        Arc::new(registry.clone()),
        Arc::new(DnsResolver::new().expect("dns")),
        Arc::new(PipePool::new(16, 65_536)),
        Arc::new(|_| {}),
        Arc::new(LinkState::new()),
    )
    .expect("runtime assemble");
    if tunnel_listen.is_some() {
        runtime
            .install_tunnel_server_with_factory(Arc::new(move || {
                Some((registry.clone(), DnsResolver::new().ok()?))
            }))
            .expect("tunnel server installs");
    }
    runtime
}

struct Receiver<'a> {
    server: &'a TunnelServerModule,
    listener: TunnelListener,
}

impl<'a> Receiver<'a> {
    async fn bind(runtime: &'a AgentRuntime) -> Self {
        let mut listeners = runtime.listen_tunnel().await.expect("tunnel listen");
        assert_eq!(listeners.len(), 1);
        Self {
            server: runtime.tunnel_server().expect("installed tunnel server"),
            listener: listeners.pop().expect("one listener"),
        }
    }

    async fn forward_once(&self) {
        let handler = self
            .server
            .accept(&self.listener)
            .await
            .expect("tunnel accept");
        handler
            .await
            .expect("tunnel task")
            .expect("tunnel forwarding");
    }
}

struct Chain<'a> {
    ingress_port: u16,
    relay: Receiver<'a>,
    egress: Receiver<'a>,
    echo: TcpListener,
}

impl Chain<'_> {
    async fn roundtrip(&self, payload: &[u8]) -> Vec<u8> {
        let client = async {
            let mut stream = TcpStream::connect(("127.0.0.1", self.ingress_port))
                .await
                .expect("echo client connect");
            stream.write_all(payload).await.expect("echo write");
            let mut buf = vec![0_u8; payload.len()];
            stream.read_exact(&mut buf).await.expect("echo read");
            stream.shutdown().await.expect("client half-close");
            assert_eq!(stream.read(&mut [0]).await.expect("client EOF"), 0);
            buf
        };
        let echo = async {
            let (mut stream, _) = self.echo.accept().await.expect("echo accept");
            let (mut reader, mut writer) = stream.split();
            tokio::io::copy(&mut reader, &mut writer)
                .await
                .expect("echo copy");
            writer.shutdown().await.expect("echo half-close");
        };
        // Each accept holds a forwarding permit even before a connection
        // arrives. Accept exactly one flow per hop and join both handlers.
        tokio::time::timeout(Duration::from_secs(10), async {
            let (response, (), (), ()) = tokio::join!(
                client,
                self.relay.forward_once(),
                self.egress.forward_once(),
                echo,
            );
            response
        })
        .await
        .expect("three-hop echo and close deadline")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_hop_agent_runtimes_forward_with_panel_down() {
    let base = temp_dir("e2e17chain");
    let signing = generate_keypair().expect("panel signing key");
    let verifying = signing.verifying_key();
    let (n_in, n_relay, n_egress, rule_id) = (uid(17_001), uid(17_002), uid(17_003), uid(17_004));

    let echo = TcpListener::bind((local_lan_ip(), 0))
        .await
        .expect("echo bind");
    let ingress_port = free_port().await;
    let relay_port = free_port().await;
    let egress_port = free_port().await;

    let registry = registries(&signing);
    let mut ingress = make_runtime(
        n_in,
        verifying,
        base.path.join("ingress"),
        registry(n_in),
        None,
    );
    let mut relay = make_runtime(
        n_relay,
        verifying,
        base.path.join("relay"),
        registry(n_relay),
        Some(relay_port),
    );
    let mut egress = make_runtime(
        n_egress,
        verifying,
        base.path.join("egress"),
        registry(n_egress),
        Some(egress_port),
    );

    let rule = chain_rule(
        rule_id,
        n_relay,
        n_egress,
        ingress_port,
        relay_port,
        egress_port,
        echo.local_addr().expect("echo addr"),
    );
    for (runtime, role) in [
        (&mut egress, TunnelRole::Egress),
        (&mut relay, TunnelRole::Relay),
        (&mut ingress, TunnelRole::Ingress),
    ] {
        let full = signed_chain_full(&signing, &rule, n_in, role);
        let report = runtime
            .apply_full_snapshot(&full, now_unix())
            .await
            .expect("signed chain apply");
        assert!(report.changed);
        assert_eq!(report.statuses.len(), 1);
        let status = &report.statuses[0];
        assert_eq!(
            status.sync_state,
            i32::from(SyncState::Applied),
            "{role:?}: {status:?}"
        );
        if role == TunnelRole::Ingress {
            assert_eq!(status.actual_listen_port, u32::from(ingress_port));
        } else {
            assert_eq!(status.actual_listen_port, 0);
            let policy = runtime.tunnel_policy().expect("receiver policy");
            assert_eq!(
                policy.relay_entry_count(),
                usize::from(role == TunnelRole::Relay)
            );
            assert_eq!(
                policy.egress_entry_count(),
                usize::from(role == TunnelRole::Egress)
            );
        }
    }

    let chain = Chain {
        ingress_port,
        relay: Receiver::bind(&relay).await,
        egress: Receiver::bind(&egress).await,
        echo,
    };

    // Control plane up: one round-trip through all three hops.
    let panel_dir = temp_dir("e2e17panel");
    let mut panel = Panel::spawn(panel_dir, SECRET, "").await;
    for node in [&ingress, &relay, &egress] {
        node.link().set_connected(true, now_unix());
    }
    assert_eq!(
        chain.roundtrip(b"hello-before-panel-kill").await,
        b"hello-before-panel-kill"
    );

    // Kill the panel binary between flows: forwarding must continue
    // through the already-applied snapshots, byte-identical.
    panel.stop().await;
    assert!(!panel.is_running(), "panel must be down");
    for node in [&ingress, &relay, &egress] {
        node.link().set_connected(false, now_unix());
    }
    let payload: Vec<u8> = (0..32_768_u32)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    assert_eq!(
        chain.roundtrip(&payload).await,
        payload,
        "3-hop runtime forwarding intact with panel down"
    );
    assert_eq!(chain.roundtrip(b"still-down").await, b"still-down");

    // Match the supervisor: release listeners before draining the runtimes.
    drop(chain);
    ingress.shutdown_and_flush().await.unwrap();
    relay.shutdown_and_flush().await.unwrap();
    egress.shutdown_and_flush().await.unwrap();
}

/// `(node, leg, [(raw_in, raw_out, wire_rx, wire_tx)])` per node.
type WalBatchPlan = [(Uuid, LegRole, Vec<(u64, u64, u64, u64)>); 3];

fn wal_totals(batches: &[relvo_proto::v1::TrafficBatchReport]) -> (u64, u64, u64, u64, u64) {
    let mut t = (0_u64, 0_u64, 0_u64, 0_u64, 0_u64);
    for batch in batches {
        for item in &batch.items {
            t.0 += item.raw_in;
            t.1 += item.raw_out;
            t.2 += item.wire_rx;
            t.3 += item.wire_tx;
            t.4 += item.diag_bytes;
        }
    }
    t
}

#[tokio::test]
async fn wal_compaction_replay_and_restart_backfill_zero_deviation() {
    let dir = temp_dir("e2e17wal");
    let period = now_unix().div_euclid(3600) * 3600 - 7200;
    let dir_path = dir.path.clone();
    let (ws, policy, group) = (uid(91), uid(92), uid(93));
    let (n_in, n_relay, n_egress, route) = (uid(94), uid(95), uid(96), uid(97));
    let (key_in, pub_in) = node_keypair();
    let (key_relay, pub_relay) = node_keypair();
    let (key_egress, pub_egress) = node_keypair();
    {
        let db = migrated_db(&dir_path).await;
        seed_workspace(&db, ws).await;
        seed_policy(&db, policy, 10, 100, 0).await;
        seed_group(
            &db,
            group,
            "ingress",
            "max_inout",
            "ingress_only",
            10_000,
            10_000,
        )
        .await;
        seed_node(
            &db,
            n_in,
            "n-in",
            &pub_in,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
        seed_node(
            &db,
            n_relay,
            "n-relay",
            &pub_relay,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
        seed_node(
            &db,
            n_egress,
            "n-egress",
            &pub_egress,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
        seed_member(&db, group, n_in).await;
        // Eligible leg groups for the seeded hops below (flush
        // derives per-leg factors and rejects hops with no
        // eligible group; ingress_only/10000 keeps prior billing
        // expectations unchanged): n_relay is non-last, n_egress last.
        seed_group(
            &db,
            uid(99),
            "relay",
            "both_sum",
            "ingress_only",
            10_000,
            10_000,
        )
        .await;
        seed_group(
            &db,
            uid(100),
            "egress",
            "both_sum",
            "ingress_only",
            10_000,
            10_000,
        )
        .await;
        seed_member(&db, uid(99), n_relay).await;
        seed_member(&db, uid(100), n_egress).await;
        seed_grant(&db, uid(98), ws, policy, 100_000_000, 0, None, None).await;
        seed_route(&db, route, ws, group, None).await;
        exec(
            &db,
            "UPDATE route SET hops_json = ? WHERE id = ?",
            vec![
                vs(&serde_json::json!([
                    {"hop_index": 0, "node_id": n_relay, "scheme": "tls",
                     "endpoint": "127.0.0.1:9443", "server_name": node_dns_name(n_relay.into_bytes())},
                    {"hop_index": 1, "node_id": n_egress, "scheme": "tls",
                     "endpoint": "127.0.0.1:9444", "server_name": node_dns_name(n_egress.into_bytes())}
                ]).to_string()),
                vu(route),
            ],
        )
        .await;
        drop(db);
    }

    // Panel up on the seeded DB, then killed ("panel down") while
    // the agents retain traffic in their WALs.
    let mut panel = Panel::spawn(
        TempDir {
            path: dir_path.clone(),
        },
        SECRET,
        "",
    )
    .await;
    panel.stop().await;
    assert!(!panel.is_running(), "panel must be down");

    // Offline retention: per-node WAL batches appended while the
    // panel is down (no flusher running). Items are the exact
    // wire shape `flush_traffic` persists.
    let item = |leg: LegRole, raw_in: u64, raw_out: u64, rx: u64, tx: u64| TrafficDeltaItem {
        rule_id: route.to_string(),
        // Panel billing conversion requires a parseable UUID
        // user_id (`billing/types.rs::from_proto`).
        user_id: uid(17_100).to_string(),
        leg_role: i32::from(leg),
        period_hour_unix: period,
        raw_in,
        raw_out,
        wire_rx: rx,
        wire_tx: tx,
        diag_bytes: 0,
    };
    let plan: WalBatchPlan = [
        (
            n_in,
            LegRole::Ingress,
            vec![
                (600, 400, 500, 300),
                (400, 100, 300, 200),
                (0, 500, 200, 200),
            ],
        ),
        (
            n_relay,
            LegRole::Relay,
            vec![(1000, 500, 900, 950), (0, 0, 100, 50)],
        ),
        (
            n_egress,
            LegRole::Egress,
            vec![(1000, 500, 1000, 1100), (0, 0, 20, 30)],
        ),
    ];
    let mut wals: Vec<(Uuid, PathBuf, TrafficWal)> = Vec::new();
    let mut expected_counted: i64 = 0;
    for (node, leg, batches) in &plan {
        let path = dir_path.join(format!("wal-{node}")).join("traffic.wal");
        let wal = TrafficWal::open(&path, WalConfig::default()).expect("wal open");
        // Ingress has three drains of the same rule/leg/hour. The two
        // other nodes each have disjoint hours and can compact losslessly.
        let step = if *node == n_in { 1 } else { 3600 };
        for (idx, (raw_in, raw_out, rx, tx)) in batches.iter().enumerate() {
            let at = period + i64::try_from(idx).unwrap() * step;
            let mut delta = item(*leg, *raw_in, *raw_out, *rx, *tx);
            delta.period_hour_unix = at;
            wal.append_batch(&node.to_string(), vec![delta], at)
                .expect("wal append while panel down");
            expected_counted += i64::try_from(rx + tx).expect("wire total");
        }
        assert_eq!(
            wal.pending_count(),
            batches.len(),
            "retained offline batches"
        );
        wals.push((*node, path, wal));
    }
    // Per-drain max_inout = 600 + 400 + 500. Folding before billing
    // would instead produce max(1000, 1000) = 1000.
    let expected_billed: i64 = 1500;

    let mut reopened: Vec<(Uuid, TrafficWal)> = Vec::new();
    for (node, path, wal) in wals {
        let original = wal.pending();
        let before = wal_totals(&original);
        let next = wal.next_seq_id();
        let outcome = wal.compact(period + 7200).expect("wal compact");
        let retained = wal.pending();
        assert_eq!(wal.next_seq_id(), next);
        assert_eq!(
            retained, original,
            "preserve every original sample and receipt"
        );
        if node == n_in {
            assert_eq!(outcome.packed_slots, 0);
            assert_eq!(wal.pending_count(), original.len());
        } else {
            assert_eq!(outcome.packed_slots, original.len() - 1);
            assert_eq!(wal.pending_count(), 1, "disjoint hours can compact");
        }
        assert_eq!(
            wal_totals(&retained),
            before,
            "compaction totals deviation = 0"
        );
        drop(wal);
        let replayed = TrafficWal::open(&path, WalConfig::default()).expect("wal replay open");
        assert_eq!(replayed.pending(), retained, "restart keeps IDs and items");
        assert_eq!(
            wal_totals(&replayed.pending()),
            before,
            "replay totals deviation = 0"
        );
        reopened.push((node, replayed));
    }

    // Restart the panel on the SAME seeded DB; agents reconnect
    // over the private control WebSocket and backfill their retained batches.
    let mut panel = Panel::spawn(
        TempDir {
            path: dir_path.clone(),
        },
        SECRET,
        "",
    )
    .await;
    let keys: std::collections::HashMap<Uuid, &relvo_crypto::ed25519::SigningKey> =
        std::collections::HashMap::from([
            (n_in, &key_in),
            (n_relay, &key_relay),
            (n_egress, &key_egress),
        ]);
    for (node, wal) in &reopened {
        let mut agent = WsAgent::connect(&panel, *node, keys[node]).await;
        let result = agent.authenticate(*node, keys[node], 0).await;
        assert!(
            result.accepted,
            "reconnect auth for {node}: {}",
            result.reason
        );
        // Archive handoff requires the active, revision-checked connection.
        // This fresh session has neither a cached generation nor a CRL.
        agent
            .send_envelope(&WsAgent::envelope(Payload::ResumeCheck(
                relvo_proto::v1::ResumeCheck {
                    protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                    cluster_epoch: result.cluster_epoch,
                    ..Default::default()
                },
            )))
            .await;
        assert!(matches!(
            agent.recv_envelope(Duration::from_secs(5)).await.payload,
            Some(Payload::FullSnapshot(_))
        ));
        assert!(matches!(
            agent.recv_envelope(Duration::from_secs(5)).await.payload,
            Some(Payload::CrlUpdate(_))
        ));
        let pending = wal.pending();
        assert_eq!(pending.len(), if *node == n_in { 3 } else { 2 });
        let group = if *node == n_in { 1 } else { 2 };
        for batch in pending.chunks(group) {
            let seq = batch[0].seq_id;
            assert!(wal.mark_sent(seq).expect("mark before handoff"));
            let payload = if *node == n_in {
                Payload::TrafficBatchReport(batch[0].clone())
            } else {
                Payload::TrafficPageFrame(relvo_proto::v1::TrafficPageFrame::pack(batch).unwrap())
            };
            // Lose the first ACK. Every original report must settle exactly once.
            for retry in [false, true] {
                agent
                    .send_envelope(&WsAgent::envelope(payload.clone()))
                    .await;
                let reply = agent.recv_envelope(Duration::from_secs(5)).await;
                let Some(Payload::TrafficBatchAck(ack)) = reply.payload else {
                    panic!("expected TrafficBatchAck, got {:?}", reply.payload);
                };
                assert_eq!(ack.seq_id, seq);
                assert_eq!(
                    usize::try_from(ack.accepted_items).unwrap(),
                    batch.iter().map(|r| r.items.len()).sum::<usize>()
                );
                if retry {
                    assert!(wal.ack(&ack).expect("wal ack"));
                    assert!(!wal.ack(&ack).expect("duplicate WAL ack"));
                }
            }
        }
        assert_eq!(wal.pending_count(), 0, "backfill drained node {node} WAL");
        drop(agent);
    }
    panel.stop().await;

    // Billing rollups must equal the sent totals exactly.
    let db = open_db(&dir_path).await;
    let used = query_i64(
        &db,
        "SELECT traffic_used_bytes AS v FROM route WHERE id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!(used, expected_billed, "backfill billed deviation = 0");
    let grant_used = query_i64(
        &db,
        "SELECT used_bytes AS v FROM quota_grant WHERE id = ?",
        vec![vu(uid(98))],
    )
    .await;
    assert_eq!(
        grant_used, expected_billed,
        "replay consumes the grant once"
    );
    let billed_sum = query_i64(
        &db,
        "SELECT COALESCE(SUM(billed_bytes),0) AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!(billed_sum, expected_billed, "delta billed deviation = 0");
    let counted = query_i64(
        &db,
        "SELECT COALESCE(SUM(counted_quota_bytes),0) AS v FROM node_traffic_rollup WHERE bucket_type = 'day'",
        vec![],
    )
    .await;
    assert_eq!(
        counted, expected_counted,
        "backfill node counted deviation = 0"
    );
    for (node, expected) in [(n_in, 3), (n_relay, 2), (n_egress, 2)] {
        let receipts = query_i64(
            &db,
            "SELECT COUNT(*) AS v FROM traffic_batch WHERE node_id = ?",
            vec![vu(node)],
        )
        .await;
        assert_eq!(
            receipts, expected,
            "one receipt per retained sequence for {node}"
        );
    }
}
