//! Hub tests exercise the session core in process with test doubles
//! and a real WebSocket loopback connection. Tests use bounded
//! polls with deadlines, no fixed sleeps except the heartbeat
//! eviction window under test.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use relvo_crypto::ed25519::{
    NonceCache, SigningKey, VerifyingKey, generate_keypair, public_key_to_hex, sign_challenge,
    verify as verify_sig,
};
use relvo_panel_core::entity::{
    ca_store, node, node_group, node_group_member, route, route_node_status, traffic_delta,
    workspace,
};
use relvo_panel_core::error::ApiError;
use relvo_panel_core::hub::db::DbCertRenewer;
use relvo_panel_core::hub::seams::{
    CertRenewer, CrlSource, HintSource, NodeKeySource, NodeSnapshot, RouteStatusSink,
    RouteStatusUpsert, SnapshotSource, TrafficSink, now_unix,
};
use relvo_panel_core::hub::signer::{
    Ed25519Signer, canonical_delta, canonical_full, delta_snapshot_hash, endpoints_sign_input,
    full_snapshot_hash,
};
use relvo_panel_core::hub::snapshot_db::DbSnapshotSource;
use relvo_panel_core::hub::{Hub, HubDeps, HubLimits};
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::services::ca::CaService;
use relvo_panel_core::services::route::RouteService;
use relvo_panel_core::state::{AppState, connect_sqlite};
use relvo_panel_core::traits::{
    AuthAction, AuthResource, AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential,
    PanelEvent, PolicyAuthorizer,
};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::rule_delta_op::Op as DeltaOp;
use relvo_proto::v1::{
    AuthResponse, CertRenewRequest, CertRenewResponse, ControlEnvelope, DiagProgressEvent,
    DiagSegmentResult, DiagStage, DiagTaskRequest, EgressRulePolicy, ErrorDetail, GuardPolicy,
    Heartbeat, HopSpec, NodeMetrics, ReachabilityProbeResult, ResumeCheck, RouteNodeStatusReport,
    RuleDeltaOp, RuleSpec, SignedDeltaBatch, TargetSpec, TrafficBatchAck, TrafficBatchReport,
    TrafficDeltaItem,
};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use sea_orm_migration::MigratorTrait;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

const EPOCH: &str = "hub-test-epoch";

// ---- fakes ---------------------------------------------------------------

struct AllowAll;
#[async_trait]
impl PolicyAuthorizer for AllowAll {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        _a: AuthAction,
        _r: AuthResource,
        _o: Option<Uuid>,
    ) -> Result<(), ApiError> {
        Ok(())
    }
}

struct NoExternal;
#[async_trait]
impl ExternalAuthenticator for NoExternal {
    async fn authenticate(&self, _c: &ExternalCredential) -> Result<Option<AuthSubject>, ApiError> {
        Ok(None)
    }
}

struct CaptureBus {
    tx: broadcast::Sender<PanelEvent>,
}
#[async_trait]
impl EventBus for CaptureBus {
    async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
        let _ = self.tx.send(event);
        Ok(())
    }
    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        self.tx.subscribe()
    }
}

#[derive(Default)]
struct FakeKeys {
    map: Mutex<HashMap<Uuid, VerifyingKey>>,
}
#[async_trait]
impl NodeKeySource for FakeKeys {
    async fn node_key(&self, node_id: Uuid) -> Result<Option<VerifyingKey>, ApiError> {
        Ok(self.map.lock().expect("keys lock").get(&node_id).copied())
    }
}

#[derive(Default)]
struct FakeSnapshots {
    by_node: Mutex<HashMap<Uuid, NodeSnapshot>>,
    routes: Mutex<HashMap<Uuid, Vec<Uuid>>>,
    calls: Arc<AtomicU64>,
}
impl FakeSnapshots {
    fn set(&self, node: Uuid, snap: NodeSnapshot) {
        self.by_node.lock().expect("snap lock").insert(node, snap);
    }
}
#[async_trait]
impl SnapshotSource for FakeSnapshots {
    async fn preview(&self, node_id: Uuid) -> Result<NodeSnapshot, ApiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .by_node
            .lock()
            .expect("snap lock")
            .get(&node_id)
            .cloned()
            .unwrap_or_else(|| NodeSnapshot::new(EPOCH, 0, vec![], vec![])))
    }
    async fn nodes_for_route(&self, route_id: Uuid) -> Result<Vec<Uuid>, ApiError> {
        Ok(self
            .routes
            .lock()
            .expect("routes lock")
            .get(&route_id)
            .cloned()
            .unwrap_or_default())
    }
}

#[derive(Default)]
struct FakeStatuses {
    recorded: Arc<Mutex<Vec<RouteStatusUpsert>>>,
}
#[async_trait]
impl RouteStatusSink for FakeStatuses {
    async fn upsert(&self, upsert: &RouteStatusUpsert) -> Result<(), ApiError> {
        self.recorded
            .lock()
            .expect("status lock")
            .push(upsert.clone());
        Ok(())
    }
}

#[derive(Default)]
struct FakeTraffic {
    calls: Arc<Mutex<Vec<(Uuid, u64)>>>,
    fail: bool,
}
#[async_trait]
impl TrafficSink for FakeTraffic {
    async fn ingest(
        &self,
        authed: Uuid,
        report: &TrafficBatchReport,
    ) -> Result<TrafficBatchAck, ApiError> {
        if self.fail {
            return Err(ApiError::bad_request("fake ingest failure"));
        }
        self.calls
            .lock()
            .expect("traffic lock")
            .push((authed, report.seq_id));
        Ok(TrafficBatchAck {
            seq_id: report.seq_id,
            accepted_items: u32::try_from(report.items.len()).unwrap_or(u32::MAX),
            ..Default::default()
        })
    }
}

struct FakeCrl {
    reads: AtomicU64,
    unavailable: AtomicBool,
    version: AtomicU64,
    serials: BTreeSet<String>,
    key: SigningKey,
}
impl CrlSource for FakeCrl {
    fn version_hint(&self) -> Option<u64> {
        Some(self.version.load(Ordering::SeqCst))
    }

    fn current(&self) -> Result<(u64, relvo_proto::v1::CrlUpdate), ApiError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(ApiError::internal("CRL temporarily unavailable"));
        }
        let version = self.version.load(Ordering::SeqCst);
        let update = relvo_panel_core::services::ca::crl::sign_crl_update(
            &self.key,
            EPOCH,
            version,
            now_unix(),
            &self.serials,
        );
        Ok((version, update))
    }
}

#[derive(Default)]
struct FakeCerts {
    fail: AtomicBool,
}
#[async_trait]
impl CertRenewer for FakeCerts {
    async fn renew(&self, _n: Uuid, _r: &CertRenewRequest) -> Result<CertRenewResponse, ApiError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(ApiError::unauthorized("certificate revoked"));
        }
        Ok(CertRenewResponse {
            cert_pem: "CERT".to_owned(),
            ca_bundle_pem: "CA".to_owned(),
            crl_signed_payload: vec![1, 2, 3],
            expires_at_unix: 1_700_000_000,
        })
    }
}

#[derive(Default)]
struct FakeHints {
    map: HashMap<Uuid, String>,
}
#[async_trait]
impl HintSource for FakeHints {
    async fn user_for_route(&self, route_id: Uuid) -> Result<Option<String>, ApiError> {
        Ok(self.map.get(&route_id).cloned())
    }
}

struct World {
    hub: Arc<Hub>,
    bus_rx: broadcast::Receiver<PanelEvent>,
    bus_tx: broadcast::Sender<PanelEvent>,
    panel_key: SigningKey,
    accepted: Arc<FakeStatuses>,
    traffic_calls: Arc<Mutex<Vec<(Uuid, u64)>>>,
    snapshots: Arc<FakeSnapshots>,
    crl: Arc<FakeCrl>,
    certs: Arc<FakeCerts>,
    keys: Arc<FakeKeys>,
}

async fn presence(world: &mut World, node_id: Uuid, status: &str) {
    let event = tokio::time::timeout(Duration::from_secs(3), world.bus_rx.recv())
        .await
        .expect("presence deadline")
        .expect("bus open");
    assert_eq!(event.event_type, format!("node_{status}"));
    assert_eq!(event.payload, json!({"node_id":node_id, "status":status}));
}

fn make_world(limits: HubLimits) -> World {
    make_world_bus_cap(limits, 256)
}

fn make_world_bus_cap(limits: HubLimits, bus_cap: usize) -> World {
    let panel_key = generate_keypair().expect("panel key");
    let (tx, bus_rx) = broadcast::channel::<PanelEvent>(bus_cap);
    let bus_tx = tx.clone();
    let snapshots = Arc::new(FakeSnapshots::default());
    let accepted = Arc::new(FakeStatuses::default());
    let traffic_calls = Arc::new(Mutex::new(Vec::new()));
    let crl = Arc::new(FakeCrl {
        reads: AtomicU64::new(0),
        unavailable: AtomicBool::new(false),
        version: AtomicU64::new(1),
        serials: BTreeSet::from(["deadbeef".to_owned()]),
        key: panel_key.clone(),
    });
    let certs = Arc::new(FakeCerts::default());
    let keys = Arc::new(FakeKeys::default());
    let hub = Hub::new(HubDeps {
        cluster_epoch: EPOCH.to_owned(),
        event_bus: Arc::new(CaptureBus { tx }),
        keys: keys.clone(),
        snapshots: snapshots.clone(),
        statuses: accepted.clone(),
        traffic: Arc::new(FakeTraffic {
            calls: traffic_calls.clone(),
            fail: false,
        }),
        crl: crl.clone(),
        certs: certs.clone(),
        hints: Arc::new(FakeHints {
            map: HashMap::new(),
        }),
        signer: Arc::new(Ed25519Signer::new(panel_key.clone())),
        nonce_cache: Arc::new(NonceCache::new(4096)),
        limits,
        hub_registry: None,
    });
    World {
        hub,
        bus_rx,
        bus_tx,
        panel_key,
        accepted,
        traffic_calls,
        snapshots,
        crl,
        certs,
        keys,
    }
}

// ---- agent harness ---------------------------------------------------------

struct Agent {
    node_id: Uuid,
    key: SigningKey,
    in_tx: mpsc::Sender<ControlEnvelope>,
    out_rx: mpsc::Receiver<ControlEnvelope>,
}

fn envelope(payload: Payload, correlation: &str, reply_to: &str) -> ControlEnvelope {
    ControlEnvelope {
        msg_id: Uuid::new_v4().to_string(),
        sent_at_unix: now_unix(),
        correlation_id: correlation.to_owned(),
        reply_to: reply_to.to_owned(),
        payload: Some(payload),
        pro_extensions: HashMap::new(),
    }
}

async fn next_payload(rx: &mut mpsc::Receiver<ControlEnvelope>) -> Payload {
    let env = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("payload within deadline")
        .expect("session channel open");
    env.payload.expect("payload present")
}

async fn wait_until(mut check: impl FnMut() -> bool, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn auth_response(
    agent_key: &SigningKey,
    node_id: Uuid,
    nonce: &[u8],
    _server_unix: i64,
    client_unix: i64,
    epoch: &str,
) -> AuthResponse {
    let nonce32: [u8; 32] = nonce.try_into().expect("32B nonce");
    AuthResponse {
        node_id: node_id.to_string(),
        nonce: nonce.to_vec(),
        client_unix,
        signature: sign_challenge(
            agent_key,
            &node_id.to_string(),
            &nonce32,
            client_unix,
            epoch,
        )
        .to_vec(),
        agent_version: "test-1".to_owned(),
        cluster_epoch: epoch.to_owned(),
    }
}
/// Raw session: returns (`in_tx`, `out_rx`) after consuming `Challenge`.
async fn raw_session(
    hub: &Arc<Hub>,
) -> (
    mpsc::Sender<ControlEnvelope>,
    mpsc::Receiver<ControlEnvelope>,
    Vec<u8>,
    i64,
) {
    let (in_tx, in_rx) = mpsc::channel(32);
    let mut out_rx = hub.spawn_session(in_rx);
    let payload = next_payload(&mut out_rx).await;
    let Payload::Challenge(challenge) = payload else {
        panic!("expected Challenge, got {payload:?}");
    };
    assert_eq!(challenge.cluster_epoch, EPOCH);
    (in_tx, out_rx, challenge.nonce, challenge.server_unix)
}

async fn connect(world: &World) -> Agent {
    let node_id = Uuid::new_v4();
    let key = generate_keypair().expect("node key");
    world
        .keys
        .map
        .lock()
        .expect("keys lock")
        .insert(node_id, key.verifying_key());
    let (in_tx, mut out_rx, nonce, server_unix) = raw_session(&world.hub).await;
    let resp = auth_response(&key, node_id, &nonce, server_unix, server_unix, EPOCH);
    in_tx
        .send(envelope(Payload::AuthResponse(resp), "", ""))
        .await
        .expect("send auth");
    match next_payload(&mut out_rx).await {
        Payload::AuthResult(result) => assert!(result.accepted, "auth accepted: {result:?}"),
        other => panic!("expected AuthResult, got {other:?}"),
    }
    Agent {
        node_id,
        key,
        in_tx,
        out_rx,
    }
}

async fn send(agent: &Agent, payload: Payload) {
    agent
        .in_tx
        .send(envelope(payload, "", ""))
        .await
        .expect("send to session");
}

fn sample_rule(rule_id: &str, version: u64) -> RuleSpec {
    RuleSpec {
        rule_id: rule_id.to_owned(),
        user_id: "user-1".to_owned(),
        version,
        listen_addr: "127.0.0.1".to_owned(),
        listen_port_start: 8080,
        listen_port_end: 8080,
        targets: vec![TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
            ..Default::default()
        }],
        ..Default::default()
    }
}

async fn resume(agent: &mut Agent, epoch: &str, version: u64, hash: Vec<u8>, crl: u64) -> Payload {
    send(
        agent,
        Payload::ResumeCheck(ResumeCheck {
            cluster_epoch: epoch.to_owned(),
            config_version: version,
            snapshot_hash: hash,
            crl_version: crl,
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            refresh_crl: false,
        }),
    )
    .await;
    next_payload(&mut agent.out_rx).await
}

fn verify_full_signed(world: &World, full: &relvo_proto::v1::FullSnapshot) {
    assert_eq!(
        full_snapshot_hash(full).as_slice(),
        full.snapshot_hash.as_slice()
    );
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&full.panel_signature);
    verify_sig(&world.panel_key.verifying_key(), &full.snapshot_hash, &sig)
        .expect("panel signature verifies");
}

fn verify_delta_signed(world: &World, batch: &SignedDeltaBatch) {
    assert_eq!(
        delta_snapshot_hash(batch).as_slice(),
        batch.snapshot_hash.as_slice()
    );
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&batch.panel_signature);
    verify_sig(&world.panel_key.verifying_key(), &batch.snapshot_hash, &sig)
        .expect("panel signature verifies");
}

// ---- golden vectors (agent runtime_test hand-built bytes) ------------------

fn f4(number: u32) -> [u8; 4] {
    number.to_be_bytes()
}
fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .expect("len")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}
fn fld(number: u32, value: &[u8]) -> Vec<u8> {
    let mut out = f4(number).to_vec();
    out.extend_from_slice(value);
    out
}

#[test]
fn hub_canonical_delta_golden_bytes() {
    let mut hop_ext = HashMap::new();
    hop_ext.insert("bkey".to_owned(), vec![2_u8]);
    hop_ext.insert("akey".to_owned(), vec![1_u8]);
    let rule = RuleSpec {
        rule_id: "r".to_owned(),
        version: 1,
        listen_addr: "127.0.0.1".to_owned(),
        listen_port_start: 8080,
        hops: vec![HopSpec {
            node_id: "n1".to_owned(),
            scheme: "tls".to_owned(),
            endpoint: "h:443".to_owned(),
            grant_id: Some(String::new()),
            pro_extensions: hop_ext,
            ..Default::default()
        }],
        targets: vec![TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
            allow_private_lan: true,
            ..Default::default()
        }],
        guard: Some(GuardPolicy {
            block_port_25: true,
            src_allow_cidrs: vec!["10.0.0.0/8".to_owned()],
            ..Default::default()
        }),
        ..Default::default()
    };
    let batch = SignedDeltaBatch {
        advance_row_versions: false,
        cluster_epoch: "e1".to_owned(),
        base_version: 0,
        target_version: 1,
        ops: vec![RuleDeltaOp {
            op: Some(DeltaOp::Rule(rule)),
        }],
        required_extensions: vec!["zeta".to_owned(), "alpha".to_owned(), "alpha".to_owned()],
        snapshot_hash: vec![9; 32],
        panel_signature: vec![7; 64],
        issued_at_unix: 12345,
    };
    let mut hop_ext_canon = f4(2).to_vec();
    hop_ext_canon.extend(lp(b"akey"));
    hop_ext_canon.extend(lp(&[1]));
    hop_ext_canon.extend(lp(b"bkey"));
    hop_ext_canon.extend(lp(&[2]));
    let mut hop = Vec::new();
    hop.extend(fld(2, &lp(b"n1")));
    hop.extend(fld(3, &lp(b"tls")));
    hop.extend(fld(4, &lp(b"h:443")));
    hop.extend(f4(10));
    hop.extend(lp(b""));
    hop.extend(fld(200, &hop_ext_canon));
    let mut target = Vec::new();
    target.extend(fld(1, &lp(b"127.0.0.1")));
    target.extend(fld(2, &80_u32.to_be_bytes()));
    target.extend(fld(5, &[1]));
    let mut guard = Vec::new();
    guard.extend(fld(1, &[1]));
    let mut src_allow = f4(1).to_vec();
    src_allow.extend(lp(b"10.0.0.0/8"));
    guard.extend(fld(3, &src_allow));
    let mut rule_canon = Vec::new();
    rule_canon.extend(fld(1, &lp(b"r")));
    rule_canon.extend(fld(3, &1_u64.to_be_bytes()));
    rule_canon.extend(fld(6, &lp(b"127.0.0.1")));
    rule_canon.extend(fld(7, &8080_u32.to_be_bytes()));
    let mut hops_field = f4(1).to_vec();
    hops_field.extend(lp(&hop));
    rule_canon.extend(fld(16, &hops_field));
    let mut targets_field = f4(1).to_vec();
    targets_field.extend(lp(&target));
    rule_canon.extend(fld(17, &targets_field));
    rule_canon.extend(fld(18, &lp(&guard)));
    let op = fld(3, &lp(&rule_canon));
    let mut expected = Vec::new();
    expected.extend(fld(1, &lp(b"e1")));
    expected.extend(fld(3, &1_u64.to_be_bytes()));
    let mut ops_field = f4(1).to_vec();
    ops_field.extend(lp(&op));
    expected.extend(fld(4, &ops_field));
    let mut req = f4(2).to_vec();
    req.extend(lp(b"alpha"));
    req.extend(lp(b"zeta"));
    expected.extend(fld(8, &req));
    assert_eq!(canonical_delta(&batch), expected);
}

#[test]
fn hub_canonical_full_hash_golden_domain() {
    let world = make_world(HubLimits::default());
    let full = relvo_proto::v1::FullSnapshot {
        cluster_epoch: "ep".to_owned(),
        config_version: 7,
        rules: vec![sample_rule("rule-a", 3)],
        snapshot_hash: vec![1; 32],
        panel_signature: vec![2; 64],
        issued_at_unix: 999,
        ..Default::default()
    };
    let mut hasher = Sha256::new();
    hasher.update(b"relvo-v1|snapshot|");
    hasher.update(2_u32.to_be_bytes());
    hasher.update(b"ep");
    hasher.update(b"|full\n");
    hasher.update(canonical_full(&full));
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(full_snapshot_hash(&full), expected);
    let mut altered = full.clone();
    altered.snapshot_hash = vec![8; 32];
    altered.panel_signature = vec![9; 64];
    altered.issued_at_unix = 42;
    assert_eq!(full_snapshot_hash(&altered), expected);
    // sign_full round-trips through the same hash + panel sig.
    let mut signed = full;
    relvo_panel_core::hub::signer::sign_full(
        &Ed25519Signer::new(world.panel_key.clone()),
        &mut signed,
        1000,
    );
    verify_full_signed(&world, &signed);
}

// ---- challenge auth --------------------------------------------------------

#[test]
fn hub_challenge_nonce_single_use_replay_rejected() {
    // Crypto-level single-use consume (hub auth path relies on it):
    // second verify of the same (nonce, ts, signature) fails.
    let key = generate_keypair().expect("key");
    let node = Uuid::new_v4().to_string();
    let nonce = [7u8; 32];
    let ts = now_unix();
    let sig = sign_challenge(&key, &node, &nonce, ts, EPOCH);
    let cache = NonceCache::new(64);
    relvo_crypto::ed25519::verify_challenge(
        &key.verifying_key(),
        &node,
        &nonce,
        ts,
        EPOCH,
        &sig,
        ts,
        &cache,
    )
    .expect("first use ok");
    assert!(
        relvo_crypto::ed25519::verify_challenge(
            &key.verifying_key(),
            &node,
            &nonce,
            ts,
            EPOCH,
            &sig,
            ts,
            &cache,
        )
        .is_err(),
        "replayed nonce rejected"
    );
}

#[tokio::test]
async fn hub_challenge_bad_signature_and_skew_rejected() {
    let world = make_world(HubLimits::default());
    let node_id = Uuid::new_v4();
    let key = generate_keypair().expect("key");
    world
        .keys
        .map
        .lock()
        .expect("keys")
        .insert(node_id, key.verifying_key());

    // Bad signature (signed by a different key).
    let (in_tx, mut out_rx, nonce, server_unix) = raw_session(&world.hub).await;
    let other = generate_keypair().expect("other key");
    let resp = auth_response(&other, node_id, &nonce, server_unix, server_unix, EPOCH);
    in_tx
        .send(envelope(Payload::AuthResponse(resp), "", ""))
        .await
        .expect("send");
    match next_payload(&mut out_rx).await {
        Payload::AuthResult(r) => assert!(!r.accepted),
        other => panic!("expected rejection, got {other:?}"),
    }
    wait_until(
        || !world.hub.is_connected(node_id),
        "no registry entry after bad sig",
    )
    .await;

    // Skew: correctly signed but client_unix far outside ±60s.
    let (in_tx, mut out_rx, nonce, server_unix) = raw_session(&world.hub).await;
    let skewed = server_unix + 3600;
    let resp = auth_response(&key, node_id, &nonce, server_unix, skewed, EPOCH);
    in_tx
        .send(envelope(Payload::AuthResponse(resp), "", ""))
        .await
        .expect("send");
    match next_payload(&mut out_rx).await {
        Payload::AuthResult(r) => assert!(!r.accepted),
        other => panic!("expected skew rejection, got {other:?}"),
    }

    // Epoch echo mismatch.
    let (in_tx, mut out_rx, nonce, server_unix) = raw_session(&world.hub).await;
    let resp = auth_response(
        &key,
        node_id,
        &nonce,
        server_unix,
        server_unix,
        "other-epoch",
    );
    in_tx
        .send(envelope(Payload::AuthResponse(resp), "", ""))
        .await
        .expect("send");
    match next_payload(&mut out_rx).await {
        Payload::AuthResult(r) => assert!(!r.accepted),
        other => panic!("expected epoch rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_pre_auth_traffic_rejected() {
    let world = make_world(HubLimits::default());
    let (in_tx, mut out_rx, _, _) = raw_session(&world.hub).await;
    in_tx
        .send(envelope(
            Payload::TrafficBatchReport(TrafficBatchReport::default()),
            "",
            "",
        ))
        .await
        .expect("send");
    // Session closes: outbound channel ends with no ack.
    let drained = tokio::time::timeout(Duration::from_secs(3), async {
        while out_rx.recv().await.is_some() {}
    })
    .await;
    assert!(drained.is_ok(), "session closed after pre-auth traffic");
    assert!(world.traffic_calls.lock().expect("calls").is_empty());
}

// ---- resume paths ------------------------------------------------------------

#[tokio::test]
async fn hub_resume_up_to_date_and_full_paths() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let snap_v3 = NodeSnapshot::new(EPOCH, 3, vec![sample_rule("r1", 3)], vec![]);
    world.snapshots.set(agent.node_id, snap_v3.clone());

    // Epoch mismatch -> Full (signed).
    match resume(&mut agent, "stale-epoch", 0, vec![], 1).await {
        Payload::FullSnapshot(full) => verify_full_signed(&world, &full),
        other => panic!("epoch mismatch must yield Full, got {other:?}"),
    }
    // The restored epoch must accompany a fresh signature on CRL v1.
    crl_seed::signed(&mut agent, &world, 1).await;
    // That full set the baseline; hash mismatch at same version -> Full.
    match resume(&mut agent, EPOCH, 3, vec![9; 32], 1).await {
        Payload::FullSnapshot(full) => verify_full_signed(&world, &full),
        other => panic!("hash mismatch must yield Full, got {other:?}"),
    }
    // Exact match -> UpToDate (the 304), with current CRL version.
    match resume(&mut agent, EPOCH, 3, snap_v3.full_hash.to_vec(), 1).await {
        Payload::UpToDate(up) => {
            assert_eq!(up.config_version, 3);
            assert_eq!(up.crl_version, 1);
        }
        other => panic!("expected UpToDate, got {other:?}"),
    }
    // CRL behind: the 304 must echo the agent's claimed crl_version
    // (agent decide_up_to_date requires exact equality with its
    // local state), with the CrlUpdate catch-up trailing behind it.
    world.crl.version.store(2, Ordering::SeqCst);
    match resume(&mut agent, EPOCH, 3, snap_v3.full_hash.to_vec(), 1).await {
        Payload::UpToDate(up) => {
            assert_eq!(up.config_version, 3);
            assert_eq!(up.crl_version, 1, "304 echoes claimed crl_version");
        }
        other => panic!("expected UpToDate, got {other:?}"),
    }
    match next_payload(&mut agent.out_rx).await {
        Payload::CrlUpdate(update) => {
            assert_eq!(update.crl_version, 2);
            assert_eq!(update.cluster_epoch, EPOCH);
        }
        other => panic!("expected CrlUpdate catch-up, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_resume_delta_when_baseline_matches() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    // A sparse change should stay a delta. Leave two rows untouched.
    let stable = [sample_rule("s1", 1), sample_rule("s2", 1)];
    let snap_v1 = NodeSnapshot::new(
        EPOCH,
        1,
        vec![sample_rule("r1", 1), stable[0].clone(), stable[1].clone()],
        vec![EgressRulePolicy {
            rule_id: "r1".to_owned(),
            version: 1,
            ..Default::default()
        }],
    );
    world.snapshots.set(agent.node_id, snap_v1.clone());
    match resume(&mut agent, EPOCH, 0, vec![], 1).await {
        Payload::FullSnapshot(full) => verify_full_signed(&world, &full),
        other => panic!("expected Full baseline, got {other:?}"),
    }
    // v2: r1 changed (port), r2 added, egress for r1 removed.
    let mut r1_new = sample_rule("r1", 2);
    r1_new.listen_port_start = 9090;
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(
            EPOCH,
            2,
            vec![
                r1_new,
                sample_rule("r2", 2),
                stable[0].clone(),
                stable[1].clone(),
            ],
            vec![],
        ),
    );
    let mut delta_hash: Vec<u8> = Vec::new();
    match resume(&mut agent, EPOCH, 1, snap_v1.full_hash.to_vec(), 1).await {
        Payload::SignedDeltaBatch(batch) => {
            verify_delta_signed(&world, &batch);
            assert_eq!(batch.base_version, 1);
            assert_eq!(batch.target_version, 2);
            delta_hash.clone_from(&batch.snapshot_hash);
            assert_eq!(batch.ops.len(), 3);
            assert!(matches!(&batch.ops[0].op, Some(DeltaOp::Rule(rule)) if rule.rule_id == "r1"));
            assert!(matches!(&batch.ops[1].op, Some(DeltaOp::DeleteEgress(id)) if id == "r1"));
            assert!(matches!(&batch.ops[2].op, Some(DeltaOp::Rule(rule)) if rule.rule_id == "r2"));
        }
        other => panic!("expected SignedDeltaBatch, got {other:?}"),
    }

    // Agent echoes the DELTA-kind hash after applying a delta
    // (agent state.rs: snapshot_hash := verified delta hash). The
    // next resume must match against that expected hash, not the
    // full-kind hash.
    let r2_new = sample_rule("r2", 3);
    assert!(!delta_hash.is_empty(), "delta hash captured");
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(
            EPOCH,
            3,
            vec![
                sample_rule("r1", 3),
                r2_new,
                stable[0].clone(),
                stable[1].clone(),
            ],
            vec![],
        ),
    );
    // r1 version field differs from v2 applied content (version 2
    // in the v2 snapshot): rebuild current to match applied+growth
    // is unnecessary — diff is content-based; +1 version gates delta.
    match resume(&mut agent, EPOCH, 2, delta_hash.clone(), 1).await {
        Payload::SignedDeltaBatch(batch) => {
            verify_delta_signed(&world, &batch);
            assert_eq!(batch.base_version, 2);
            assert_eq!(batch.target_version, 3);
            delta_hash.clone_from(&batch.snapshot_hash);
        }
        other => panic!("delta-kind resume must yield delta, got {other:?}"),
    }
    // 304 after delta: claimed (3, delta_hash) with current == applied.
    match resume(&mut agent, EPOCH, 3, delta_hash, 1).await {
        Payload::UpToDate(up) => {
            assert_eq!(up.config_version, 3);
            assert_eq!(up.crl_version, 1);
        }
        other => panic!("expected UpToDate after delta, got {other:?}"),
    }
}

// ---- steady dispatch ---------------------------------------------------------

#[tokio::test]
async fn hub_traffic_ack_binding_and_no_ack_on_forge() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let report = TrafficBatchReport {
        node_id: agent.node_id.to_string(),
        seq_id: 7,
        reported_at_unix: now_unix(),
        items: vec![TrafficDeltaItem {
            rule_id: Uuid::new_v4().to_string(),
            leg_role: i32::from(relvo_proto::v1::LegRole::Ingress),
            raw_in: 10,
            ..Default::default()
        }],
    };
    send(&agent, Payload::TrafficBatchReport(report)).await;
    match next_payload(&mut agent.out_rx).await {
        Payload::TrafficBatchAck(ack) => {
            assert_eq!(ack.seq_id, 7);
            assert_eq!(ack.accepted_items, 1);
        }
        other => panic!("expected ack, got {other:?}"),
    }
    // Idempotent replay at the hub seam records the call again; the
    // billing engine dedupes by (node, seq) — hub must at least ack
    // only via the sink, which is asserted by the forged case:
    let forged = TrafficBatchReport {
        node_id: Uuid::new_v4().to_string(),
        seq_id: 8,
        reported_at_unix: now_unix(),
        items: vec![TrafficDeltaItem::default()],
    };
    send(&agent, Payload::TrafficBatchReport(forged)).await;
    match next_payload(&mut agent.out_rx).await {
        Payload::ErrorDetail(err) => assert_eq!(err.code, "node_mismatch"),
        other => panic!("expected node_mismatch error, got {other:?}"),
    }
    assert_eq!(world.traffic_calls.lock().expect("calls").len(), 1);
}

#[tokio::test]
async fn hub_status_report_persists_and_publishes() {
    let mut world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    presence(&mut world, agent.node_id, "online").await;
    let route_id = Uuid::new_v4();
    world
        .snapshots
        .routes
        .lock()
        .unwrap()
        .insert(route_id, vec![agent.node_id]);
    let mut rule = sample_rule(&route_id.to_string(), 4);
    rule.lifecycle_state = relvo_proto::v1::RouteLifecycleState::Active.into();
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(EPOCH, 4, vec![rule], vec![]),
    );
    let mut report = RouteNodeStatusReport {
        node_id: agent.node_id.to_string(),
        rule_id: route_id.to_string(),
        version: 4,
        sync_state: i32::from(relvo_proto::v1::SyncState::Applied),
        actual_listen_port: 8080,
        error: None,
        reported_at_unix: now_unix(),
    };
    // Topology alone is insufficient before sending this rule.
    send(&agent, Payload::RouteStatusReport(report.clone())).await;
    assert!(matches!(
        next_payload(&mut agent.out_rx).await,
        Payload::ErrorDetail(_)
    ));
    assert!(matches!(
        resume(&mut agent, EPOCH, 0, vec![], 1).await,
        Payload::FullSnapshot(_)
    ));
    for port in [0, 8081] {
        report.actual_listen_port = port;
        send(&agent, Payload::RouteStatusReport(report.clone())).await;
        assert!(matches!(
            next_payload(&mut agent.out_rx).await,
            Payload::ErrorDetail(_)
        ));
    }
    assert!(world.accepted.recorded.lock().unwrap().is_empty());
    report.actual_listen_port = 8080;
    send(&agent, Payload::RouteStatusReport(report)).await;
    wait_until(
        || !world.accepted.recorded.lock().expect("rec").is_empty(),
        "status upsert recorded",
    )
    .await;
    let recorded = world.accepted.recorded.lock().expect("rec").clone();
    assert_eq!(recorded[0].state, "synced");
    assert_eq!(recorded[0].applied_version, 4);
    assert_eq!(recorded[0].route_id, route_id);
    // Plane B event published.
    let event = tokio::time::timeout(Duration::from_secs(3), world.bus_rx.recv())
        .await
        .expect("event within deadline")
        .expect("bus open");
    assert_eq!(event.event_type, "route.status");
}

#[tokio::test]
async fn hub_diag_progress_forwarding_dedupes_seq() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let (_msg_id, mut waiter) = world
        .hub
        .dispatch_with_pending(
            agent.node_id,
            Payload::DiagTaskRequest(DiagTaskRequest {
                task_id: "task-1".to_owned(),
                rule_id: "r1".to_owned(),
                target_host: "127.0.0.1".to_owned(),
                target_port: 80,
                ..Default::default()
            }),
            "corr-1",
        )
        .expect("dispatch diag");
    match next_payload(&mut agent.out_rx).await {
        Payload::DiagTaskRequest(req) => assert_eq!(req.task_id, "task-1"),
        other => panic!("expected diag request at agent, got {other:?}"),
    }
    for seq in [1_u32, 2, 2, 3] {
        agent
            .in_tx
            .send(envelope(
                Payload::DiagProgressEvent(DiagProgressEvent {
                    task_id: "task-1".to_owned(),
                    seq,
                    completed: seq == 3,
                    ..Default::default()
                }),
                "corr-1",
                "",
            ))
            .await
            .expect("send progress");
    }
    let mut seqs = Vec::new();
    for _ in 0..3 {
        let env = tokio::time::timeout(Duration::from_secs(3), waiter.recv())
            .await
            .expect("waiter within deadline")
            .expect("waiter open");
        match env.payload {
            Some(Payload::DiagProgressEvent(ev)) => seqs.push(ev.seq),
            other => panic!("expected progress, got {other:?}"),
        }
    }
    assert_eq!(seqs, vec![1, 2, 3], "duplicate seq dropped");
    // Reachability result resolves by probe id fallback.
    let (_id, mut probe_rx) = world
        .hub
        .dispatch_with_pending(
            agent.node_id,
            Payload::ReachabilityProbeRequest(relvo_proto::v1::ReachabilityProbeRequest {
                probe_id: "probe-9".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: 443,
                ..Default::default()
            }),
            "probe-9",
        )
        .expect("dispatch probe");
    let _ = next_payload(&mut agent.out_rx).await;
    agent
        .in_tx
        .send(envelope(
            Payload::ReachabilityProbeResult(ReachabilityProbeResult {
                probe_id: "probe-9".to_owned(),
                reachable: true,
                latency_ms: 1.5,
                ..Default::default()
            }),
            "",
            "",
        ))
        .await
        .expect("send result");
    let env = tokio::time::timeout(Duration::from_secs(3), probe_rx.recv())
        .await
        .expect("probe within deadline")
        .expect("probe open");
    assert!(matches!(
        env.payload,
        Some(Payload::ReachabilityProbeResult(_))
    ));
}

fn diag_segment(hop_index: u32) -> DiagSegmentResult {
    DiagSegmentResult {
        hop_index,
        from_node_id: format!("node-{hop_index}"),
        to_label: format!("hop-{hop_index}"),
        latency_ms: 1.5 + f64::from(hop_index),
        packet_loss_pct: 2.5,
        reachable: hop_index.is_multiple_of(2),
        error_message: String::new(),
        ..Default::default()
    }
}

async fn recv_diag_progress(world: &mut World, task_id: &str) -> PanelEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "diag.progress for {task_id} within deadline"
        );
        let event = tokio::time::timeout(remaining, world.bus_rx.recv())
            .await
            .expect("event within deadline")
            .expect("bus open");
        if event.event_type == "diag.progress" && event.payload["task_id"] == json!(task_id) {
            return event;
        }
    }
}

#[tokio::test]
async fn hub_diag_progress_web_projection_carries_segments_and_error() {
    let mut world = make_world(HubLimits::default());
    let agent = connect(&world).await;
    send(
        &agent,
        Payload::DiagProgressEvent(DiagProgressEvent {
            task_id: "task-proj".to_owned(),
            seq: 7,
            stage_state: i32::from(DiagStage::Running),
            completed: true,
            throughput_mbps: 12.5,
            segments: vec![diag_segment(0), diag_segment(1)],
            error: Some(ErrorDetail {
                code: "diag_failed".to_owned(),
                message: "boom".to_owned(),
                params: HashMap::from([("hop".to_owned(), "1".to_owned())]),
            }),
            ..Default::default()
        }),
    )
    .await;
    let event = recv_diag_progress(&mut world, "task-proj").await;
    assert_eq!(event.event_type, "diag.progress");
    assert_eq!(event.payload["task_id"], json!("task-proj"));
    assert_eq!(event.payload["seq"], json!(7));
    assert_eq!(
        event.payload["stage_state"],
        json!(i32::from(DiagStage::Running))
    );
    assert_eq!(event.payload["completed"], json!(true));
    assert_eq!(event.payload["throughput_mbps"], json!(12.5));
    assert!(
        !event
            .payload
            .as_object()
            .unwrap()
            .contains_key("error_code")
    );
    assert_eq!(event.payload["error"]["code"], json!("diag_failed"));
    assert_eq!(
        event.payload["segments"],
        json!([
            {
                "hop_index": 0,
                "from_node_id": "node-0",
                "to_label": "hop-0",
                "latency_ms": 1.5,
                "packet_loss_pct": 2.5,
                "reachable": true,
                "error_message": "",
            },
            {
                "hop_index": 1,
                "from_node_id": "node-1",
                "to_label": "hop-1",
                "latency_ms": 2.5,
                "packet_loss_pct": 2.5,
                "reachable": false,
                "error_message": "",
            },
        ])
    );
    assert_eq!(
        event.payload["error"],
        json!({
            "code": "diag_failed",
            "message": "boom",
            "params": { "hop": "1" },
        })
    );
}

#[tokio::test]
async fn hub_diag_progress_web_projection_without_error_emits_nulls() {
    let mut world = make_world(HubLimits::default());
    let agent = connect(&world).await;
    send(
        &agent,
        Payload::DiagProgressEvent(DiagProgressEvent {
            task_id: "task-plain".to_owned(),
            seq: 1,
            stage_state: i32::from(DiagStage::Started),
            ..Default::default()
        }),
    )
    .await;
    let event = recv_diag_progress(&mut world, "task-plain").await;
    assert_eq!(event.payload["segments"], json!([]));
    assert_eq!(event.payload["error"], serde_json::Value::Null);
    assert!(
        !event
            .payload
            .as_object()
            .unwrap()
            .contains_key("error_code")
    );
}

#[tokio::test]
async fn hub_diag_progress_web_projection_oversized_segments_truncated() {
    let mut world = make_world(HubLimits::default());
    let agent = connect(&world).await;
    send(
        &agent,
        Payload::DiagProgressEvent(DiagProgressEvent {
            task_id: "task-rogue".to_owned(),
            seq: 1,
            segments: (0..6).map(diag_segment).collect(),
            ..Default::default()
        }),
    )
    .await;
    let event = recv_diag_progress(&mut world, "task-rogue").await;
    let segments = event.payload["segments"]
        .as_array()
        .expect("segments is an array");
    assert_eq!(segments.len(), 4, "capped at 3 hops + 1 handshake segment");
    let hop_indexes: Vec<u32> = segments
        .iter()
        .map(|seg| {
            u32::try_from(seg["hop_index"].as_u64().expect("hop_index number"))
                .expect("hop_index fits u32")
        })
        .collect();
    assert_eq!(
        hop_indexes,
        vec![0, 1, 2, 3],
        "first segments kept, in wire order"
    );
}

#[tokio::test]
async fn hub_pending_per_node_cap_conflicts() {
    let limits = HubLimits {
        pending_per_node: 1,
        ..Default::default()
    };
    let world = make_world(limits);
    let agent = connect(&world).await;
    world
        .hub
        .dispatch_with_pending(
            agent.node_id,
            Payload::DiagTaskRequest(DiagTaskRequest::default()),
            "c1",
        )
        .expect("first pending ok");
    let err = world
        .hub
        .dispatch_with_pending(
            agent.node_id,
            Payload::DiagTaskRequest(DiagTaskRequest::default()),
            "c2",
        )
        .expect_err("second pending must conflict");
    assert_eq!(err.code.as_str(), "CONFLICT");
}

#[tokio::test]
async fn hub_cert_renew_ok_and_revoked_error() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let request = CertRenewRequest {
        node_id: agent.node_id.to_string(),
        csr_pem: "CSR".to_owned(),
        current_serial_hex: "aa".to_owned(),
    };
    send(&agent, Payload::CertRenewRequest(request.clone())).await;
    match next_payload(&mut agent.out_rx).await {
        Payload::CertRenewResponse(resp) => assert_eq!(resp.cert_pem, "CERT"),
        other => panic!("expected cert response, got {other:?}"),
    }
    world.certs.fail.store(true, Ordering::SeqCst);
    send(&agent, Payload::CertRenewRequest(request)).await;
    match next_payload(&mut agent.out_rx).await {
        Payload::ErrorDetail(err) => assert_eq!(err.code, "UNAUTHORIZED"),
        other => panic!("expected error detail, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_unknown_payload_error_detail_but_survives() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    agent
        .in_tx
        .send(ControlEnvelope {
            payload: None,
            ..envelope(Payload::Heartbeat(Heartbeat::default()), "", "")
        })
        .await
        .expect("send empty payload");
    match next_payload(&mut agent.out_rx).await {
        Payload::ErrorDetail(err) => assert_eq!(err.code, "unknown_payload"),
        other => panic!("expected unknown_payload error, got {other:?}"),
    }
    // Connection survives: a following traffic report still acks.
    send(
        &agent,
        Payload::TrafficBatchReport(TrafficBatchReport {
            node_id: agent.node_id.to_string(),
            seq_id: 1,
            reported_at_unix: now_unix(),
            items: vec![],
        }),
    )
    .await;
    match next_payload(&mut agent.out_rx).await {
        Payload::TrafficBatchAck(ack) => assert_eq!(ack.seq_id, 1),
        other => panic!("expected ack after unknown payload, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_diag_cross_node_injection_dropped() {
    let world = make_world(HubLimits::default());
    let mut agent1 = connect(&world).await;
    let agent2 = connect(&world).await;
    let (_id, mut waiter) = world
        .hub
        .dispatch_with_pending(
            agent1.node_id,
            Payload::DiagTaskRequest(DiagTaskRequest {
                task_id: "t".to_owned(),
                ..Default::default()
            }),
            "corr-x",
        )
        .expect("dispatch diag");
    let _ = next_payload(&mut agent1.out_rx).await;
    // Forged progress from a different node must not reach the waiter.
    agent2
        .in_tx
        .send(envelope(
            Payload::DiagProgressEvent(DiagProgressEvent {
                task_id: "t".to_owned(),
                seq: 1,
                throughput_mbps: 111.0,
                ..Default::default()
            }),
            "corr-x",
            "",
        ))
        .await
        .expect("send forged");
    agent1
        .in_tx
        .send(envelope(
            Payload::DiagProgressEvent(DiagProgressEvent {
                task_id: "t".to_owned(),
                seq: 1,
                throughput_mbps: 222.0,
                ..Default::default()
            }),
            "corr-x",
            "",
        ))
        .await
        .expect("send legit");
    let env = tokio::time::timeout(Duration::from_secs(3), waiter.recv())
        .await
        .expect("waiter within deadline")
        .expect("waiter open");
    match env.payload {
        Some(Payload::DiagProgressEvent(ev)) => {
            assert_eq!(
                ev.throughput_mbps, 222.0,
                "only the owning node's event delivered"
            );
        }
        other => panic!("expected progress, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_pending_reregister_replaces_without_leak() {
    let limits = HubLimits {
        pending_per_node: 1,
        ..Default::default()
    };
    let world = make_world(limits);
    let agent = connect(&world).await;
    let (_a, _rx_a) = world
        .hub
        .dispatch_with_pending(
            agent.node_id,
            Payload::DiagTaskRequest(DiagTaskRequest::default()),
            "corr-r",
        )
        .expect("first register");
    let (_b, mut rx_b) = world
        .hub
        .dispatch_with_pending(
            agent.node_id,
            Payload::DiagTaskRequest(DiagTaskRequest::default()),
            "corr-r",
        )
        .expect("re-register replaces, not conflicts");
    let err = world
        .hub
        .dispatch_with_pending(
            agent.node_id,
            Payload::DiagTaskRequest(DiagTaskRequest::default()),
            "corr-other",
        )
        .expect_err("per-node cap still enforced after replace");
    assert_eq!(err.code.as_str(), "CONFLICT");
    agent
        .in_tx
        .send(envelope(
            Payload::DiagProgressEvent(DiagProgressEvent {
                task_id: "t".to_owned(),
                seq: 1,
                ..Default::default()
            }),
            "corr-r",
            "",
        ))
        .await
        .expect("send progress");
    let env = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
        .await
        .expect("replacement waiter within deadline")
        .expect("replacement waiter open");
    assert!(matches!(env.payload, Some(Payload::DiagProgressEvent(_))));
}

#[tokio::test]
async fn hub_status_forged_route_rejected() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    send(
        &agent,
        Payload::RouteStatusReport(RouteNodeStatusReport {
            node_id: agent.node_id.to_string(),
            rule_id: Uuid::new_v4().to_string(),
            version: 1,
            sync_state: i32::from(relvo_proto::v1::SyncState::Applied),
            reported_at_unix: now_unix(),
            ..Default::default()
        }),
    )
    .await;
    match next_payload(&mut agent.out_rx).await {
        Payload::ErrorDetail(err) => {
            assert!(
                err.code.contains("bound") || err.code.contains("mismatch"),
                "code={}",
                err.code
            );
        }
        other => panic!("expected binding ErrorDetail, got {other:?}"),
    }
    assert!(
        world.accepted.recorded.lock().expect("rec").is_empty(),
        "forged status persisted nothing"
    );
}

#[tokio::test]
async fn hub_push_two_bumps_sends_full_not_delta() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let snap_v1 = NodeSnapshot::new(EPOCH, 1, vec![sample_rule("r1", 1)], vec![]);
    world.snapshots.set(agent.node_id, snap_v1);
    match resume(&mut agent, EPOCH, 0, vec![], 1).await {
        Payload::FullSnapshot(full) => verify_full_signed(&world, &full),
        other => panic!("expected baseline Full, got {other:?}"),
    }
    // Two bumps between pushes: agent apply_delta requires
    // target == base+1, so the hub must fall back to Full.
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(
            EPOCH,
            3,
            vec![sample_rule("r1", 3), sample_rule("r2", 3)],
            vec![],
        ),
    );
    world.hub.notify_routes_changed(&[agent.node_id]).await;
    match next_payload(&mut agent.out_rx).await {
        Payload::FullSnapshot(full) => {
            verify_full_signed(&world, &full);
            assert_eq!(full.config_version, 3);
            assert_eq!(full.rules.len(), 2);
        }
        other => panic!("two-bump push must be Full, got {other:?}"),
    }
    // Same-version different content must also be Full (never base==target delta).
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(EPOCH, 3, vec![sample_rule("r9", 3)], vec![]),
    );
    world.hub.notify_routes_changed(&[agent.node_id]).await;
    match next_payload(&mut agent.out_rx).await {
        Payload::FullSnapshot(full) => assert_eq!(full.rules[0].rule_id, "r9"),
        other => panic!("same-version change must be Full, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_pump_lagged_resyncs_all_connected() {
    let limits = HubLimits {
        debounce: Duration::from_millis(20),
        ..Default::default()
    };
    let world = make_world_bus_cap(limits, 2);
    let mut agent = connect(&world).await;
    let snap_v1 = NodeSnapshot::new(EPOCH, 1, vec![sample_rule("r1", 1)], vec![]);
    world.snapshots.set(agent.node_id, snap_v1);
    match resume(&mut agent, EPOCH, 0, vec![], 1).await {
        Payload::FullSnapshot(_) => {}
        other => panic!("expected baseline Full, got {other:?}"),
    }
    world.hub.start_pump().await;
    // Warmup: let the pump task subscribe (its subscription is
    // created on first poll) and flush a no-op debounce cycle
    // while the snapshot still equals the baseline.
    let _ = world.bus_tx.send(PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: "route.changed".to_owned(),
        actor_id: None,
        payload: json!({ "route_id": Uuid::new_v4().to_string() }),
        occurred_at_unix: now_unix(),
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(
            EPOCH,
            2,
            vec![sample_rule("r1", 2), sample_rule("r2", 2)],
            vec![],
        ),
    );
    // Flood far beyond broadcast capacity without yielding: the
    // pump lags and must resync every connected node.
    for _ in 0..12 {
        let _ = world.bus_tx.send(PanelEvent {
            event_id: Uuid::new_v4(),
            event_type: "route.changed".to_owned(),
            actor_id: None,
            payload: json!({ "route_id": Uuid::new_v4().to_string() }),
            occurred_at_unix: now_unix(),
        });
    }
    match next_payload(&mut agent.out_rx).await {
        Payload::SignedDeltaBatch(batch) => {
            assert_eq!(batch.target_version, 2);
        }
        Payload::FullSnapshot(full) => assert_eq!(full.config_version, 2),
        other => panic!("lagged resync must push current snapshot, got {other:?}"),
    }
    world.hub.stop_pump().await;
}

// ---- push paths --------------------------------------------------------------

#[tokio::test]
async fn hub_quota_hint_projection_versions() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let route_id = Uuid::new_v4();
    world
        .snapshots
        .routes
        .lock()
        .expect("routes")
        .insert(route_id, vec![agent.node_id]);
    // Rebuild hub hints seam: FakeHints in make_world is empty, so
    // drive via handle_quota_event after injecting through a fresh
    // world is not possible — instead assert the empty-mapping
    // no-op, then verify projection on a dedicated hub below.
    let event = PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: "quota_exceeded".to_owned(),
        actor_id: None,
        payload: json!({
            "route_id": route_id.to_string(),
            "traffic_used_bytes": 900,
            "traffic_limit_bytes": 1000,
            "cutoff_mode": "hard_cut",
            "grant_exhausted": false,
        }),
        occurred_at_unix: now_unix(),
    };
    world.hub.handle_quota_event(&event).await;
    // No user mapping -> no hint sent; session stays quiet. Prove
    // liveness with a heartbeat-driven traffic ack afterwards.
    send(
        &agent,
        Payload::TrafficBatchReport(TrafficBatchReport {
            node_id: agent.node_id.to_string(),
            seq_id: 3,
            reported_at_unix: now_unix(),
            ..Default::default()
        }),
    )
    .await;
    match next_payload(&mut agent.out_rx).await {
        Payload::TrafficBatchAck(_) => {}
        other => panic!("expected ack (no hint without user), got {other:?}"),
    }

    // Dedicated hub with a user mapping.
    let hints_world = make_world_with_hints(route_id, "user-42");
    let mut agent2 = connect(&hints_world).await;
    hints_world
        .snapshots
        .routes
        .lock()
        .expect("routes")
        .insert(route_id, vec![agent2.node_id]);
    hints_world.hub.handle_quota_event(&event).await;
    match next_payload(&mut agent2.out_rx).await {
        Payload::QuotaBudgetHint(hint) => {
            assert_eq!(hint.user_id, "user-42");
            assert_eq!(hint.remaining_bytes, 100);
            assert_eq!(
                hint.budget_state,
                i32::from(relvo_proto::v1::QuotaBudgetState::HardFuse)
            );
            assert_eq!(hint.version, 1);
        }
        other => panic!("expected quota hint, got {other:?}"),
    }
    hints_world.hub.handle_quota_event(&event).await;
    match next_payload(&mut agent2.out_rx).await {
        Payload::QuotaBudgetHint(hint) => assert_eq!(hint.version, 2),
        other => panic!("expected second hint, got {other:?}"),
    }
}

fn make_world_with_hints(route_id: Uuid, user: &str) -> World {
    // Same construction as make_world but with a hint mapping; done
    // by rebuilding deps would leak fakes, so construct directly.
    let panel_key = generate_keypair().expect("panel key");
    let (tx, bus_rx) = broadcast::channel::<PanelEvent>(256);
    let bus_tx = tx.clone();
    let snapshots = Arc::new(FakeSnapshots::default());
    let accepted = Arc::new(FakeStatuses::default());
    let traffic_calls = Arc::new(Mutex::new(Vec::new()));
    let crl = Arc::new(FakeCrl {
        reads: AtomicU64::new(0),
        unavailable: AtomicBool::new(false),
        version: AtomicU64::new(1),
        serials: BTreeSet::from(["deadbeef".to_owned()]),
        key: panel_key.clone(),
    });
    let certs = Arc::new(FakeCerts::default());
    let keys = Arc::new(FakeKeys::default());
    let hub = Hub::new(HubDeps {
        cluster_epoch: EPOCH.to_owned(),
        event_bus: Arc::new(CaptureBus { tx }),
        keys: keys.clone(),
        snapshots: snapshots.clone(),
        statuses: accepted.clone(),
        traffic: Arc::new(FakeTraffic {
            calls: traffic_calls.clone(),
            fail: false,
        }),
        crl: crl.clone(),
        certs: certs.clone(),
        hints: Arc::new(FakeHints {
            map: HashMap::from([(route_id, user.to_owned())]),
        }),
        signer: Arc::new(Ed25519Signer::new(panel_key.clone())),
        nonce_cache: Arc::new(NonceCache::new(4096)),
        limits: HubLimits::default(),
        hub_registry: None,
    });
    World {
        hub,
        bus_rx,
        bus_tx,
        panel_key,
        accepted,
        traffic_calls,
        snapshots,
        crl,
        certs,
        keys,
    }
}

#[path = "hub/crl_seed.rs"]
mod crl_seed;

#[tokio::test]
async fn hub_crl_broadcast_on_notify() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    world.crl.version.store(5, Ordering::SeqCst);
    let (delivered, connected) = world.hub.notify_crl_changed().await.expect("crl broadcast");
    assert_eq!(
        (delivered, connected),
        (1, 1),
        "one connected agent, CRL delivered to it"
    );
    match next_payload(&mut agent.out_rx).await {
        Payload::CrlUpdate(update) => {
            assert_eq!(update.crl_version, 5);
            assert_eq!(update.revoked_serial_hex, vec!["deadbeef".to_owned()]);
        }
        other => panic!("expected CrlUpdate, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_crl_broadcast_counts_zero_connected() {
    let world = make_world(HubLimits::default());
    let (delivered, connected) = world
        .hub
        .notify_crl_changed()
        .await
        .expect("crl broadcast with nobody connected");
    assert_eq!(
        (delivered, connected),
        (0, 0),
        "empty broadcast must report zero delivery (handler pushed=false)"
    );
}

#[path = "hub/upgrade.rs"]
mod upgrade;

#[tokio::test]
async fn hub_endpoints_update_signature_verifies() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    world
        .hub
        .notify_endpoints_changed(
            vec!["wss://agent.example:8443".to_owned()],
            vec!["ab".repeat(32)],
        )
        .await
        .expect("endpoints broadcast");
    match next_payload(&mut agent.out_rx).await {
        Payload::EndpointsUpdate(update) => {
            assert_eq!(update.epoch, 1);
            assert_eq!(update.cluster_epoch, EPOCH);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&update.panel_signature);
            verify_sig(
                &world.panel_key.verifying_key(),
                &endpoints_sign_input(&update),
                &sig,
            )
            .expect("endpoints signature verifies per §4.1.8");
        }
        other => panic!("expected EndpointsUpdate, got {other:?}"),
    }
}

#[tokio::test]
async fn hub_slow_consumer_disconnected() {
    let limits = HubLimits {
        outbound_per_node: 2,
        ..Default::default()
    };
    let world = make_world(limits);
    let mut agent = connect(&world).await;
    // Drain nothing further: two CRL broadcasts fill the queue
    // (capacity 2), the third must disconnect rather than block.
    let _ = &mut agent;
    world.hub.notify_crl_changed().await.expect("crl 1");
    world.hub.notify_crl_changed().await.expect("crl 2");
    world.hub.notify_crl_changed().await.expect("crl 3");
    wait_until(
        || !world.hub.is_connected(agent.node_id),
        "slow node disconnected",
    )
    .await;
}

#[tokio::test]
async fn hub_heartbeat_eviction() {
    let limits = HubLimits {
        heartbeat_interval: Duration::from_millis(60),
        heartbeat_misses: 2,
        ..Default::default()
    };
    let mut world = make_world(limits);
    let agent = connect(&world).await;
    presence(&mut world, agent.node_id, "online").await;
    wait_until(
        || !world.hub.is_connected(agent.node_id),
        "heartbeat timeout eviction",
    )
    .await;
    presence(&mut world, agent.node_id, "offline").await;
    assert!(world.bus_rx.try_recv().is_err());
}

#[tokio::test]
async fn hub_registry_replace_semantics_fake() {
    // Hub-level slot semantics (the AppState mirror uses the same
    // code path): reconnect replaces, stale session closes.
    let mut world = make_world(HubLimits::default());
    let mut first = connect(&world).await;
    presence(&mut world, first.node_id, "online").await;
    let node_id = first.node_id;
    // Second session for the same node: re-register the same key
    // under a fresh channel pair by hand.
    let (alpha_tx, beta_rx) = mpsc::channel(32);
    let mut gamma_rx = world.hub.spawn_session(beta_rx);
    let Payload::Challenge(ch_b) = next_payload(&mut gamma_rx).await else {
        panic!("challenge2");
    };
    let resp = auth_response(
        &first.key,
        node_id,
        &ch_b.nonce,
        ch_b.server_unix,
        ch_b.server_unix,
        EPOCH,
    );
    alpha_tx
        .send(envelope(Payload::AuthResponse(resp), "", ""))
        .await
        .expect("auth2");
    match next_payload(&mut gamma_rx).await {
        Payload::AuthResult(r) => assert!(r.accepted),
        other => panic!("expected auth2 accepted, got {other:?}"),
    }
    // First session's outbound channel now ends (replaced+closed).
    let first_closed = tokio::time::timeout(Duration::from_secs(3), async {
        while first.out_rx.recv().await.is_some() {}
    })
    .await;
    assert!(first_closed.is_ok(), "stale session closed on replace");
    assert!(world.hub.is_connected(node_id));
    let replacement = tokio::time::timeout(Duration::from_secs(3), world.bus_rx.recv())
        .await
        .expect("replacement deadline")
        .expect("bus open");
    assert_eq!(replacement.event_type, "node_control_replaced");
    assert_eq!(replacement.actor_id, Some(node_id));
    assert_eq!(
        replacement.payload,
        json!({"node_id":node_id, "status":"online"})
    );
    assert!(
        world.bus_rx.try_recv().is_err(),
        "stale session must not announce an outage"
    );
    // Dropping the live session's inbound unregisters the node.
    drop(alpha_tx);
    wait_until(
        || !world.hub.is_connected(node_id),
        "disconnect removes registry entry",
    )
    .await;
    presence(&mut world, node_id, "offline").await;
    assert!(world.bus_rx.try_recv().is_err());
    let _ = &mut first;
}

// ---- metrics + pending API surface -------------------------------------------

#[tokio::test]
async fn hub_metrics_published_and_cached() {
    let mut world = make_world(HubLimits::default());
    let agent = connect(&world).await;
    presence(&mut world, agent.node_id, "online").await;
    send(
        &agent,
        Payload::NodeMetrics(NodeMetrics {
            node_id: agent.node_id.to_string(),
            cpu_pct: 12.5,
            nic_rx_bytes_total: 901,
            nic_tx_bytes_total: 103,
            agent_version: "test-1".to_owned(),
            ..Default::default()
        }),
    )
    .await;
    let event = tokio::time::timeout(Duration::from_secs(3), world.bus_rx.recv())
        .await
        .expect("metrics event")
        .expect("bus open");
    assert_eq!(event.event_type, "node.metrics");
    assert_eq!(event.payload["cpu_pct"], json!(12.5));
    assert_eq!(event.payload["nic_rx_bytes_total"], json!(901));
    assert_eq!(event.payload["nic_tx_bytes_total"], json!(103));
}

// ---- DB integration: route mutation -> debounced delta -> status persist -----

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "single flat DB integration scenario")]
async fn hub_db_route_mutation_pushes_delta_and_persists_status() {
    let dir = std::env::temp_dir().join(format!("relvo-hub-test-{}.db", Uuid::new_v4()));
    let url = format!("sqlite://{}", dir.display());
    let db = connect_sqlite(&url).await.expect("connect db");
    Migrator::up(&db, None).await.expect("migrate");

    let node_id = Uuid::new_v4();
    let agent_key = generate_keypair().expect("agent key");
    let ws_id = Uuid::new_v4();
    let group_id = Uuid::new_v4();

    workspace::ActiveModel {
        id: Set(ws_id),
        kind: Set("team".to_owned()),
        name: Set("ws".to_owned()),
        status: Set("active".to_owned()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&db)
    .await
    .expect("workspace");
    node_group::ActiveModel {
        id: Set(group_id),
        name: Set("in".to_owned()),
        role: Set("ingress".to_owned()),
        public_addrs: Set(None),
        billing_direction: Set("both_sum".to_owned()),
        multiplier_mode: Set("ingress_only".to_owned()),
        multiplier_bps: Set(10_000),
        overhead_factor_bps: Set(10_000),
        allow_private_targets: Set(false),
        source_policy: Set(None),
    }
    .insert(&db)
    .await
    .expect("group");
    node::ActiveModel {
        id: Set(node_id),
        origin: Set("local".to_owned()),
        peer_grant_id: Set(None),
        name: Set("n-in".to_owned()),
        status: Set("online".to_owned()),
        port_pool_spec: Set("18000-18999".to_owned()),
        reserved_ports: Set("18080".to_owned()),
        nat_port_map: Set(None),
        listen_ips: Set(json!(["0.0.0.0"])),
        public_addrs: Set(json!([])),
        tunnel_endpoint: Set(json!({"addr":"ingress.example","port":9000})),
        ed25519_pubkey: Set(public_key_to_hex(&agent_key.verifying_key())),
        monthly_traffic_limit_bytes: Set(None),
        billing_reset_day: Set(1),
        billing_timezone: Set("UTC".to_owned()),
        node_billing_direction: Set("nic_bidir_rx_plus_tx".to_owned()),
        over_limit_action: Set("alert".to_owned()),
        provider: Set(None),
        expires_at: Set(None),
        max_offline_secs: Set(None),
        min_retained_seq_id: Set(0),
        config_version: Set(0),
    }
    .insert(&db)
    .await
    .expect("node");
    node_group_member::ActiveModel {
        group_id: Set(group_id),
        node_id: Set(node_id),
        weight: Set(100),
        priority: Set(0),
        is_backup: Set(false),
    }
    .insert(&db)
    .await
    .expect("member");

    let (tx, _rx) = broadcast::channel::<PanelEvent>(256);
    let mut state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-hub-secret",
    );
    EPOCH.clone_into(&mut state.cluster_epoch);

    let panel_key = generate_keypair().expect("panel key");
    let verifier = panel_key.verifying_key();
    let limits = HubLimits {
        debounce: Duration::from_millis(30),
        ..Default::default()
    };
    let hub = Hub::from_state(&state, Arc::new(Ed25519Signer::new(panel_key)), limits)
        .expect("from_state with no CA wired validates trivially");
    hub.start_pump().await;

    // Agent connects over channels (DB seams live).
    let (in_tx, in_rx) = mpsc::channel(32);
    let mut out_rx = hub.spawn_session(in_rx);
    let Payload::Challenge(ch) = next_payload(&mut out_rx).await else {
        panic!("challenge");
    };
    let resp = auth_response(
        &agent_key,
        node_id,
        &ch.nonce,
        ch.server_unix,
        ch.server_unix,
        EPOCH,
    );
    in_tx
        .send(envelope(Payload::AuthResponse(resp), "", ""))
        .await
        .expect("auth");
    match next_payload(&mut out_rx).await {
        Payload::AuthResult(r) => assert!(r.accepted),
        other => panic!("auth accepted expected, got {other:?}"),
    }
    // Resume against empty DB -> signed Full (baseline v0).
    in_tx
        .send(envelope(
            Payload::ResumeCheck(ResumeCheck {
                cluster_epoch: EPOCH.to_owned(),
                config_version: 0,
                snapshot_hash: vec![],
                crl_version: 0,
                protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                refresh_crl: false,
            }),
            "",
            "",
        ))
        .await
        .expect("resume");
    match next_payload(&mut out_rx).await {
        Payload::FullSnapshot(full) => {
            assert_eq!(full.cluster_epoch, EPOCH);
            assert_eq!(full.rules, [] as [RuleSpec; 0]);
        }
        other => panic!("expected initial Full, got {other:?}"),
    }

    // The route service bumps the node's
    // config_version and publishes route.changed on the same bus.
    let req: relvo_panel_core::dto::route::RouteCreateRequest = serde_json::from_value(json!({
        "workspace_id": ws_id,
        "ingress_group_id": group_id,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": "18081",
        "targets": [{"host": "origin.example", "port": 443}]
    }))
    .expect("create request");
    let created = RouteService::from_state(&state)
        .create(&req, None)
        .await
        .expect("route create");
    let route_id = created.id;

    // Debounced pump pushes a signed delta for the new route.
    match next_payload(&mut out_rx).await {
        Payload::SignedDeltaBatch(batch) => {
            assert_eq!(batch.base_version, 0);
            assert_eq!(batch.target_version, 1);
            assert_eq!(
                batch.ops.len(),
                2,
                "rule upsert + direct-route egress upsert"
            );
            assert!(
                matches!(&batch.ops[0].op, Some(DeltaOp::Rule(rule)) if rule.rule_id == route_id.to_string())
            );
            assert!(
                matches!(&batch.ops[1].op, Some(DeltaOp::EgressPolicy(policy)) if policy.rule_id == route_id.to_string())
            );
            assert_eq!(
                delta_snapshot_hash(&batch).as_slice(),
                batch.snapshot_hash.as_slice()
            );
        }
        Payload::FullSnapshot(full) => {
            // Acceptable fallback shape, but the delta path is the
            // contract under test.
            assert_eq!(full.rules.len(), 1);
            panic!("expected delta, got full fallback");
        }
        other => panic!("expected delta push, got {other:?}"),
    }

    // Agent ACKs via RouteNodeStatusReport -> DB row persisted.
    in_tx
        .send(envelope(
            Payload::RouteStatusReport(RouteNodeStatusReport {
                node_id: node_id.to_string(),
                rule_id: route_id.to_string(),
                version: 1,
                sync_state: i32::from(relvo_proto::v1::SyncState::Applied),
                actual_listen_port: 18081,
                ..Default::default()
            }),
            "",
            "",
        ))
        .await
        .expect("status report");
    let mut row_found = false;
    for _ in 0..200 {
        let row = route_node_status::Entity::find()
            .filter(route_node_status::Column::RouteId.eq(route_id))
            .filter(route_node_status::Column::NodeId.eq(node_id))
            .one(&db)
            .await
            .expect("status query");
        // The route service creates a "pending" row for a new route. The
        // hub upsert must advance it to synced/applied_version 1.
        if let Some(row) = row
            && row.state == "synced"
            && row.applied_version == 1
        {
            row_found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(row_found, "route_node_status row persisted");
    user_rates::check(&state, node_id, ws_id, &mut out_rx, &verifier).await;

    hub.stop_pump().await;
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&dir);
}

async fn serve_hub(hub: Arc<Hub>) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let app = relvo_panel_core::hub::ws::agent_ws_router(hub, "/agent");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    addr
}

#[tokio::test]
async fn hub_ws_oversized_frame_rejected() {
    let limits = HubLimits {
        max_message_size: 4096,
        ..Default::default()
    };
    let world = make_world(limits);
    let addr = serve_hub(world.hub.clone()).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
        .await
        .expect("ws connect");
    let _ = ws
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            vec![0u8; 64 * 1024].into(),
        ))
        .await;
    // Server must close the connection (frame cap). A Challenge
    // may already be queued ahead of the close; drain to it.
    let mut closed = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(2), ws.next()).await {
            Ok(None | Some(Err(_) | Ok(tokio_tungstenite::tungstenite::Message::Close(_)))) => {
                closed = true;
                break;
            }
            Ok(Some(Ok(_))) => {}
            Err(_) => break,
        }
    }
    assert!(closed, "server closed oversized-frame connection");
}

#[tokio::test]
async fn hub_ws_over_cap_upgrade_rejected() {
    let limits = HubLimits {
        max_connections_global: 1,
        ..Default::default()
    };
    let world = make_world(limits);
    let addr = serve_hub(world.hub.clone()).await;
    let (mut ws1, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
        .await
        .expect("first ws connect");
    let second = tokio_tungstenite::connect_async(format!("ws://{addr}/agent")).await;
    assert!(
        second.is_err(),
        "over-cap upgrade must be rejected, got {second:?}"
    );
    let _ = ws1.close(None).await;
}

#[tokio::test]
async fn hub_ws_preauth_disconnect_frees_slot() {
    let limits = HubLimits {
        max_connections_global: 1,
        ..Default::default()
    };
    let world = make_world(limits);
    let addr = serve_hub(world.hub.clone()).await;
    let (ws1, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
        .await
        .expect("first ws connect");
    drop(ws1);
    // Bounded poll: slot frees once the server notices the drop.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok((mut ws, _)) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/agent")).await
        {
            let _ = ws.close(None).await;
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pre-auth slot freed after disconnect"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn seed_node_row(db: &sea_orm::DatabaseConnection, id: Uuid, name: &str, pubkey_hex: &str) {
    node::ActiveModel {
        id: Set(id),
        origin: Set("local".to_owned()),
        peer_grant_id: Set(None),
        name: Set(name.to_owned()),
        status: Set("online".to_owned()),
        port_pool_spec: Set("18000-18999".to_owned()),
        reserved_ports: Set("18080".to_owned()),
        nat_port_map: Set(None),
        listen_ips: Set(json!(["0.0.0.0"])),
        public_addrs: Set(json!([])),
        tunnel_endpoint: Set(json!({"addr":"ingress.example","port":9000})),
        ed25519_pubkey: Set(pubkey_hex.to_owned()),
        monthly_traffic_limit_bytes: Set(None),
        billing_reset_day: Set(1),
        billing_timezone: Set("UTC".to_owned()),
        node_billing_direction: Set("nic_bidir_rx_plus_tx".to_owned()),
        over_limit_action: Set("alert".to_owned()),
        provider: Set(None),
        expires_at: Set(None),
        max_offline_secs: Set(None),
        min_retained_seq_id: Set(0),
        config_version: Set(0),
    }
    .insert(db)
    .await
    .expect("seed node");
}

async fn seed_ws_group_node(
    db: &sea_orm::DatabaseConnection,
    pubkey_hex: &str,
) -> (Uuid, Uuid, Uuid) {
    let ws_id = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let node_id = Uuid::new_v4();
    workspace::ActiveModel {
        id: Set(ws_id),
        kind: Set("team".to_owned()),
        name: Set("ws".to_owned()),
        status: Set("active".to_owned()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(db)
    .await
    .expect("seed workspace");
    node_group::ActiveModel {
        id: Set(group_id),
        name: Set("in".to_owned()),
        role: Set("ingress".to_owned()),
        public_addrs: Set(None),
        billing_direction: Set("both_sum".to_owned()),
        multiplier_mode: Set("ingress_only".to_owned()),
        multiplier_bps: Set(10_000),
        overhead_factor_bps: Set(10_000),
        allow_private_targets: Set(false),
        source_policy: Set(None),
    }
    .insert(db)
    .await
    .expect("seed group");
    seed_node_row(db, node_id, "n-in", pubkey_hex).await;
    node_group_member::ActiveModel {
        group_id: Set(group_id),
        node_id: Set(node_id),
        weight: Set(100),
        priority: Set(0),
        is_backup: Set(false),
    }
    .insert(db)
    .await
    .expect("seed member");
    (ws_id, group_id, node_id)
}

async fn migrated_temp_db() -> (sea_orm::DatabaseConnection, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("relvo-hub-b-test-{}.db", Uuid::new_v4()));
    let db = connect_sqlite(&format!("sqlite://{}", path.display()))
        .await
        .expect("connect db");
    Migrator::up(&db, None).await.expect("migrate");
    (db, path)
}

#[tokio::test]
async fn hub_db_cert_renew_mints_when_due() {
    let (db, path) = migrated_temp_db().await;
    let secret_dir = std::env::temp_dir().join(format!("relvo-hub-ca-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&secret_dir).expect("secret dir");
    let ca = CaService::load_or_create(db.clone(), &secret_dir, EPOCH)
        .await
        .expect("ca load");
    let node_id = Uuid::new_v4();
    let key = generate_keypair().expect("node key");
    let pubkey_hex = public_key_to_hex(&key.verifying_key());
    seed_node_row(&db, node_id, "n-cert", &pubkey_hex).await;
    let issued = ca
        .issue_node_cert(node_id, &[], &[], &pubkey_hex)
        .await
        .expect("issue initial cert");
    let renewer = DbCertRenewer::new(Some(ca.clone()), db.clone());
    let request = CertRenewRequest {
        node_id: node_id.to_string(),
        csr_pem: "CSR".to_owned(),
        current_serial_hex: issued.serial_hex.clone(),
    };
    // Fresh 30d cert: explicit not-due, no empty-cert masquerade.
    let err = renewer
        .renew(node_id, &request)
        .await
        .expect_err("fresh cert must be not-due");
    assert!(err.message.contains("not due"), "not-due explicit: {err}");
    // Foreign owner fails closed.
    let err = renewer
        .renew(Uuid::new_v4(), &request)
        .await
        .expect_err("foreign serial must fail");
    assert!(err.message.contains("not issued"), "owner check: {err}");
    // Make the ledger entry due and reload the CA (in-memory state
    // re-reads the persisted ledger).
    let row = ca_store::Entity::find_by_id(1)
        .one(&db)
        .await
        .expect("ca row query")
        .expect("ca row");
    let mut ledger: HashMap<String, String> =
        serde_json::from_str(&row.issued_serials_json).expect("ledger json");
    ledger.insert(
        issued.serial_hex.clone(),
        format!("{node_id}|{}", now_unix() - 10),
    );
    let before = ledger.len();
    let mut active: ca_store::ActiveModel = row.into();
    active.issued_serials_json = Set(serde_json::to_string(&ledger).expect("ledger json"));
    active.update(&db).await.expect("ledger update");
    let ca2 = CaService::load_or_create(db.clone(), &secret_dir, EPOCH)
        .await
        .expect("ca reload");
    let expired = DbCertRenewer::new(Some(ca2), db.clone())
        .renew(node_id, &request)
        .await
        .expect_err("expired identities must re-enroll");
    assert!(expired.message.contains("expired"));
    // Simulate a still-valid 30-day certificate last signed 25 hours ago.
    ledger.insert(
        issued.serial_hex.clone(),
        format!("{node_id}|{}", now_unix() + 30 * 86_400 - 25 * 3600),
    );
    let mut active: ca_store::ActiveModel = ca_store::Entity::find_by_id(1)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    active.issued_serials_json = Set(serde_json::to_string(&ledger).unwrap());
    active.update(&db).await.unwrap();
    let ca2 = CaService::load_or_create(db.clone(), &secret_dir, EPOCH)
        .await
        .unwrap();
    let renewer2 = DbCertRenewer::new(Some(ca2.clone()), db.clone());
    let resp = renewer2
        .renew(node_id, &request)
        .await
        .expect("due cert renews");
    assert!(
        resp.cert_pem.contains("BEGIN CERTIFICATE"),
        "minted cert PEM returned"
    );
    assert!(resp.expires_at_unix > now_unix(), "new expiry in future");
    // Ledger grew by exactly the newly minted serial for this node.
    let row2 = ca_store::Entity::find_by_id(1)
        .one(&db)
        .await
        .expect("ca row query 2")
        .expect("ca row 2");
    let ledger2: HashMap<String, String> =
        serde_json::from_str(&row2.issued_serials_json).expect("ledger2 json");
    assert_eq!(ledger2.len(), before + 1, "new serial recorded in ledger");
    // Revoked serial fails closed even when due.
    ca2.revoke_serial(&issued.serial_hex)
        .await
        .expect("revoke old serial");
    let err = renewer2
        .renew(node_id, &request)
        .await
        .expect_err("revoked must fail closed");
    assert!(err.message.contains("revoked"), "revoked explicit: {err}");
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&secret_dir);
}

#[tokio::test]
async fn hub_from_state_rejects_mismatched_signer() {
    let (db, path) = migrated_temp_db().await;
    let secret_dir = std::env::temp_dir().join(format!("relvo-hub-ca2-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&secret_dir).expect("secret dir");
    let ca = CaService::load_or_create(db.clone(), &secret_dir, EPOCH)
        .await
        .expect("ca load");
    let (tx, _rx) = broadcast::channel::<PanelEvent>(16);
    let mut state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-hub-secret",
    );
    EPOCH.clone_into(&mut state.cluster_epoch);
    state.ca_service = Some(ca);
    let random_key = generate_keypair().expect("random signer key");
    let result = Hub::from_state(
        &state,
        Arc::new(Ed25519Signer::new(random_key)),
        HubLimits::default(),
    );
    assert!(result.is_err(), "mismatched panel signer must be rejected");
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&secret_dir);
}

async fn connect_db_agent(
    hub: &Arc<Hub>,
    node_id: Uuid,
    key: &SigningKey,
) -> (
    mpsc::Sender<ControlEnvelope>,
    mpsc::Receiver<ControlEnvelope>,
) {
    let ((in_tx, in_rx), _unused) = {
        let (a, b) = mpsc::channel(32);
        ((a, b), ())
    };
    let mut out_rx = hub.spawn_session(in_rx);
    let Payload::Challenge(ch) = next_payload(&mut out_rx).await else {
        panic!("challenge");
    };
    let resp = auth_response(
        key,
        node_id,
        &ch.nonce,
        ch.server_unix,
        ch.server_unix,
        EPOCH,
    );
    in_tx
        .send(envelope(Payload::AuthResponse(resp), "", ""))
        .await
        .expect("auth send");
    match next_payload(&mut out_rx).await {
        Payload::AuthResult(r) => assert!(r.accepted, "db agent auth accepted"),
        other => panic!("expected AuthResult, got {other:?}"),
    }
    in_tx
        .send(envelope(
            Payload::ResumeCheck(ResumeCheck {
                cluster_epoch: EPOCH.to_owned(),
                config_version: 0,
                snapshot_hash: vec![],
                crl_version: 0,
                protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                refresh_crl: false,
            }),
            "",
            "",
        ))
        .await
        .expect("resume send");
    let _ = next_payload(&mut out_rx).await;
    (in_tx, out_rx)
}

fn traffic_report(route_id: Uuid, hour_start: i64, node: Uuid, seq: u64) -> TrafficBatchReport {
    TrafficBatchReport {
        node_id: node.to_string(),
        seq_id: seq,
        reported_at_unix: now_unix(),
        items: vec![TrafficDeltaItem {
            rule_id: route_id.to_string(),
            user_id: String::new(),
            leg_role: i32::from(relvo_proto::v1::LegRole::Ingress),
            raw_in: 100,
            raw_out: 50,
            period_hour_unix: hour_start,
            ..Default::default()
        }],
    }
}

async fn delta_rows(db: &sea_orm::DatabaseConnection, route_id: Uuid) -> usize {
    traffic_delta::Entity::find()
        .filter(traffic_delta::Column::RouteId.eq(route_id))
        .all(db)
        .await
        .expect("delta query")
        .len()
}

struct DbTrafficSetup {
    db: sea_orm::DatabaseConnection,
    path: std::path::PathBuf,
    hub: Arc<Hub>,
    route_id: Uuid,
    node1: Uuid,
    key1: SigningKey,
    node2: Uuid,
    key2: SigningKey,
    hour_start: i64,
}

async fn setup_db_traffic_hub() -> DbTrafficSetup {
    let (db, path) = migrated_temp_db().await;
    let key1 = generate_keypair().expect("key1");
    let (ws_id, group_id, node1) =
        seed_ws_group_node(&db, &public_key_to_hex(&key1.verifying_key())).await;
    let node2 = Uuid::new_v4();
    let key2 = generate_keypair().expect("key2");
    seed_node_row(
        &db,
        node2,
        "n-outsider",
        &public_key_to_hex(&key2.verifying_key()),
    )
    .await;
    let (tx, _rx) = broadcast::channel::<PanelEvent>(64);
    let mut state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-hub-secret",
    );
    EPOCH.clone_into(&mut state.cluster_epoch);
    let panel_key = generate_keypair().expect("panel key");
    let hub = Hub::from_state(
        &state,
        Arc::new(Ed25519Signer::new(panel_key)),
        HubLimits::default(),
    )
    .expect("hub from_state");
    let req: relvo_panel_core::dto::route::RouteCreateRequest = serde_json::from_value(json!({
        "workspace_id": ws_id,
        "ingress_group_id": group_id,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": "18081",
        "targets": [{"host": "origin.example", "port": 443}]
    }))
    .expect("create request");
    let created = RouteService::from_state(&state)
        .create(&req, None)
        .await
        .expect("route create");
    let route_id = created.id;
    let hour_start = now_unix() - now_unix().rem_euclid(3600);
    DbTrafficSetup {
        db,
        path,
        hub,
        route_id,
        node1,
        key1,
        node2,
        key2,
        hour_start,
    }
}

#[tokio::test]
async fn hub_db_traffic_binding_ack_and_forge() {
    let DbTrafficSetup {
        db,
        path,
        hub,
        route_id,
        node1,
        key1,
        node2,
        key2,
        hour_start,
    } = setup_db_traffic_hub().await;
    // Bound node: ack + persisted delta rows.
    let (in_tx1, mut out_rx1) = connect_db_agent(&hub, node1, &key1).await;
    in_tx1
        .send(envelope(
            Payload::TrafficBatchReport(traffic_report(route_id, hour_start, node1, 1)),
            "",
            "",
        ))
        .await
        .expect("bound report send");
    match next_payload(&mut out_rx1).await {
        Payload::TrafficBatchAck(ack) => {
            assert_eq!(ack.seq_id, 1);
            assert_eq!(ack.accepted_items, 1);
        }
        other => panic!("bound node must ack, got {other:?}"),
    }
    assert_eq!(
        delta_rows(&db, route_id).await,
        1,
        "bound traffic persisted"
    );
    // Unbound authenticated node: ErrorDetail, no ack, zero new rows.
    let (in_tx2, mut out_rx2) = connect_db_agent(&hub, node2, &key2).await;
    in_tx2
        .send(envelope(
            Payload::TrafficBatchReport(traffic_report(route_id, hour_start, node2, 1)),
            "",
            "",
        ))
        .await
        .expect("forged report send");
    match next_payload(&mut out_rx2).await {
        Payload::ErrorDetail(err) => {
            assert_eq!(err.code, "FORBIDDEN", "billing binding rejection: {err:?}");
        }
        other => panic!("unbound node must get ErrorDetail, got {other:?}"),
    }
    assert_eq!(
        delta_rows(&db, route_id).await,
        1,
        "forged traffic persisted nothing"
    );
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn hub_db_traffic_page_cannot_precede_revision_confirmation() {
    use relvo_proto::v1::TrafficPageFrame;
    let f = Box::pin(setup_db_traffic_hub()).await;
    let (tx, mut rx, nonce, now) = raw_session(&f.hub).await;
    let auth = auth_response(&f.key1, f.node1, &nonce, now, now, EPOCH);
    tx.send(envelope(Payload::AuthResponse(auth), "", ""))
        .await
        .unwrap();
    assert!(matches!(next_payload(&mut rx).await,Payload::AuthResult(r) if r.accepted));
    let frame =
        TrafficPageFrame::pack(&[traffic_report(f.route_id, f.hour_start, f.node1, 1)]).unwrap();
    tx.send(envelope(
        Payload::TrafficPageFrame(frame),
        "before-resume",
        "",
    ))
    .await
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(delta_rows(&f.db, f.route_id).await, 0);
    f.db.close().await.expect("close db");
    let _ = std::fs::remove_file(&f.path);
}

#[tokio::test]
async fn hub_db_traffic_page_requires_every_reporter_and_one_durable_ack() {
    use relvo_proto::v1::TrafficPageFrame;
    let f = Box::pin(setup_db_traffic_hub()).await;
    let make = |node, seq| traffic_report(f.route_id, f.hour_start, node, seq);
    let page = |reports: &[TrafficBatchReport]| {
        envelope(
            Payload::TrafficPageFrame(TrafficPageFrame::pack(reports).unwrap()),
            "replay",
            "",
        )
    };
    let (tx, mut rx) = connect_db_agent(&f.hub, f.node1, &f.key1).await;
    assert!(TrafficPageFrame::pack(&[make(f.node1, 1), make(f.node2, 2)]).is_err());
    let bad = page(&[make(f.node2, 1), make(f.node2, 2)]);
    tx.send(bad)
        .await
        .expect("mismatched authenticated identity");
    assert!(matches!(
        next_payload(&mut rx).await,
        Payload::ErrorDetail(_)
    ));
    assert_eq!(delta_rows(&f.db, f.route_id).await, 0);
    let valid = page(&[make(f.node1, 1), make(f.node1, 2), make(f.node1, 4)]);
    let mut corrupt = valid.clone();
    let Some(Payload::TrafficPageFrame(wire)) = &mut corrupt.payload else {
        panic!()
    };
    wire.zlib_columns.push(0);
    tx.send(corrupt).await.expect("trailing data");
    assert!(matches!(
        next_payload(&mut rx).await,
        Payload::ErrorDetail(_)
    ));
    assert_eq!(delta_rows(&f.db, f.route_id).await, 0);
    for _ in 0..2 {
        tx.send(valid.clone()).await.expect("replay");
        let response = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("receipt within deadline")
            .expect("session channel open");
        assert_eq!(response.reply_to, valid.msg_id);
        assert_eq!(response.correlation_id, "replay");
        match response.payload.expect("payload present") {
            Payload::TrafficBatchAck(ack) => assert_eq!((ack.seq_id, ack.accepted_items), (1, 3)),
            _ => panic!("expected one durable page receipt"),
        }
        assert_eq!(delta_rows(&f.db, f.route_id).await, 3);
    }
    let (foreign, mut foreign_rx) = connect_db_agent(&f.hub, f.node2, &f.key2).await;
    foreign
        .send(page(&[make(f.node2, 5), make(f.node2, 7)]))
        .await
        .expect("unassigned reporter");
    assert!(matches!(
        next_payload(&mut foreign_rx).await,
        Payload::ErrorDetail(_)
    ));
    assert_eq!(delta_rows(&f.db, f.route_id).await, 3);
    f.db.close().await.expect("close db");
    let _ = std::fs::remove_file(&f.path);
}

#[tokio::test]
async fn hub_db_guard_overrides_applied() {
    let (db, path) = migrated_temp_db().await;
    let key = generate_keypair().expect("node key");
    let (ws_id, group_id, node_id) =
        seed_ws_group_node(&db, &public_key_to_hex(&key.verifying_key())).await;
    let (tx, _rx) = broadcast::channel::<PanelEvent>(16);
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-hub-secret",
    );
    let req: relvo_panel_core::dto::route::RouteCreateRequest = serde_json::from_value(json!({
        "workspace_id": ws_id,
        "ingress_group_id": group_id,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": "18082",
        "max_concurrent_conns_override": 7,
        "max_concurrent_per_ip_override": 9,
        "targets": [{"host": "origin.example", "port": 443}]
    }))
    .expect("create request");
    let created = RouteService::from_state(&state)
        .create(&req, None)
        .await
        .expect("route create");
    let source = DbSnapshotSource::new(db.clone(), EPOCH);
    let snap = source.preview(node_id).await.expect("snapshot");
    let rule = snap
        .rules
        .iter()
        .find(|r| r.rule_id == created.id.to_string())
        .expect("rule present");
    let guard = rule.guard.as_ref().expect("guard present");
    assert_eq!(guard.max_concurrent_conns, 7, "conns override applied");
    assert_eq!(guard.max_concurrent_per_ip, 9, "src ips override applied");
    // Invalid persisted overrides cannot silently disable guard limits.
    let row = route::Entity::find_by_id(created.id)
        .one(&db)
        .await
        .expect("route query")
        .expect("route row");
    let mut active: route::ActiveModel = row.into();
    active.max_concurrent_conns_override = Set(Some(-5));
    active.max_concurrent_per_ip_override = Set(Some(-1));
    active.update(&db).await.expect("route update");
    let snap2 = source.preview(node_id).await.expect("snapshot 2");
    assert!(
        snap2.rules.is_empty(),
        "invalid guard overrides must withhold the route"
    );
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&path);
}

// ---- real WS loopback smoke ----------------------------------------------------

#[tokio::test]
async fn hub_ws_loopback_real_socket() {
    let world = make_world(HubLimits::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let hub = world.hub.clone();
    let app = relvo_panel_core::hub::ws::agent_ws_router(hub, "/agent");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let node_id = Uuid::new_v4();
    let key = generate_keypair().expect("node key");
    world
        .keys
        .map
        .lock()
        .expect("keys")
        .insert(node_id, key.verifying_key());
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/agent"))
        .await
        .expect("ws connect");
    let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("challenge deadline")
        .expect("ws frame")
        .expect("ws ok");
    let tokio_tungstenite::tungstenite::Message::Binary(bytes) = frame else {
        panic!("expected binary challenge frame");
    };
    let challenge_env = ControlEnvelope::decode(bytes.as_ref()).expect("decode challenge");
    let Payload::Challenge(challenge) = challenge_env.payload.expect("challenge payload") else {
        panic!("expected Challenge payload");
    };
    let resp = auth_response(
        &key,
        node_id,
        &challenge.nonce,
        challenge.server_unix,
        challenge.server_unix,
        EPOCH,
    );
    let mut buf = Vec::new();
    envelope(Payload::AuthResponse(resp), "", "")
        .encode(&mut buf)
        .expect("encode");
    ws.send(tokio_tungstenite::tungstenite::Message::Binary(buf.into()))
        .await
        .expect("send auth");
    let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("auth result deadline")
        .expect("ws frame")
        .expect("ws ok");
    let tokio_tungstenite::tungstenite::Message::Binary(bytes) = frame else {
        panic!("expected binary auth frame");
    };
    let result_env = ControlEnvelope::decode(bytes.as_ref()).expect("decode auth result");
    match result_env.payload {
        Some(Payload::AuthResult(r)) => assert!(r.accepted),
        other => panic!("expected accepted AuthResult, got {other:?}"),
    }
    let mut buf = Vec::new();
    envelope(
        Payload::ResumeCheck(ResumeCheck {
            cluster_epoch: EPOCH.to_owned(),
            config_version: 0,
            snapshot_hash: vec![],
            crl_version: 0,
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            refresh_crl: false,
        }),
        "",
        "",
    )
    .encode(&mut buf)
    .expect("encode resume");
    ws.send(tokio_tungstenite::tungstenite::Message::Binary(buf.into()))
        .await
        .expect("send resume");
    let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("full deadline")
        .expect("ws frame")
        .expect("ws ok");
    let tokio_tungstenite::tungstenite::Message::Binary(bytes) = frame else {
        panic!("expected binary full frame");
    };
    let full_env = ControlEnvelope::decode(bytes.as_ref()).expect("decode full");
    match full_env.payload {
        Some(Payload::FullSnapshot(full)) => verify_full_signed(&world, &full),
        other => panic!("expected FullSnapshot, got {other:?}"),
    }
}

// ---- Node-state snapshot encoding and endpoint epochs ----

#[tokio::test]
async fn endpoints_epoch_survives_hub_reconstruction() {
    let path = std::env::temp_dir().join(format!("relvo-endpoints-epoch-{}.log", Uuid::new_v4()));
    let world = make_world(HubLimits::default());
    world.hub.set_endpoints_epoch_store(path.clone());
    assert_eq!(world.hub.current_endpoints_epoch(), 0);
    world
        .hub
        .notify_endpoints_changed(vec!["a.example:9000".to_owned()], vec![])
        .await
        .expect("endpoints 1");
    world
        .hub
        .notify_endpoints_changed(vec!["b.example:9000".to_owned()], vec![])
        .await
        .expect("endpoints 2");
    assert_eq!(world.hub.current_endpoints_epoch(), 2);
    assert_eq!(std::fs::read_to_string(&path).expect("store"), "1\n2\n");
    drop(world);
    // Restart: a fresh hub seeded from the same store restores 2,
    // so the next issuance is 3 (agents reject <= persisted).
    let world2 = make_world(HubLimits::default());
    world2.hub.set_endpoints_epoch_store(path.clone());
    assert_eq!(world2.hub.current_endpoints_epoch(), 2);
    world2
        .hub
        .notify_endpoints_changed(vec!["c.example:9000".to_owned()], vec![])
        .await
        .expect("endpoints 3");
    assert_eq!(world2.hub.current_endpoints_epoch(), 3);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn endpoints_epoch_persist_failure_is_err_and_skips_broadcast() {
    // Wired store whose parent is a regular FILE: create-dir and
    // append both fail (ENOTDIR). Issuance must Err and broadcast
    // nothing — emitting the epoch anyway could strand agents
    // after a restart reissues it.
    let blocker = std::env::temp_dir().join(format!("relvo-epoch-blocker-{}", Uuid::new_v4()));
    std::fs::write(&blocker, b"not a directory").expect("blocker file");
    let path = blocker.join("epoch.log");
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    world.hub.set_endpoints_epoch_store(path);
    let err = world
        .hub
        .notify_endpoints_changed(vec!["a.example:9000".to_owned()], vec![])
        .await
        .expect_err("wired persist failure must propagate");
    assert!(
        err.message.contains("persist failed"),
        "loud persist error: {err:?}"
    );
    // No broadcast reached the connected agent.
    let stray = tokio::time::timeout(Duration::from_millis(150), agent.out_rx.recv()).await;
    assert!(
        stray.is_err(),
        "no EndpointsUpdate may be broadcast on persist failure"
    );
    let _ = std::fs::remove_file(&blocker);
}

#[tokio::test]
async fn diag_budgets_exceeding_pending_ttl_are_validation_errors() {
    use relvo_panel_core::error::ErrorCode;
    use relvo_panel_core::hub::web::DiagViewer;
    use relvo_panel_core::routes::diag::{DiagTaskDispatcher as _, HubDiagTaskDispatcher};
    use relvo_panel_core::routes::diag_reach::{DiagDispatcher as _, HubDiagDispatcher};
    use relvo_proto::v1::{DiagTaskRequest, DiagThroughputRequest, ReachabilityProbeRequest};

    // Small injected TTL (5s): budgets beyond ttl-2s (=3s) must be
    // rejected at request time even for an OFFLINE node (validation
    // precedes the connectivity 404), so a lowered production TTL
    // cannot silently turn diag calls into late timeouts.
    let limits = HubLimits {
        pending_ttl: Duration::from_secs(5),
        ..HubLimits::default()
    };
    let world = make_world(limits);
    let offline = Uuid::new_v4();
    let principal = DiagViewer {
        user_id: Uuid::new_v4(),
        workspace_id: Some(Uuid::new_v4()),
    };

    let task_dispatcher = HubDiagTaskDispatcher::new(world.hub.clone());
    let err = task_dispatcher
        .throughput(
            offline,
            DiagThroughputRequest {
                duration_secs: 15,
                ..Default::default()
            },
            principal,
        )
        .await
        .expect_err("15s throughput vs 5s TTL");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert_eq!(
        err.params.get("field").map(String::as_str),
        Some("duration_secs")
    );

    let err = task_dispatcher
        .segment(
            offline,
            DiagTaskRequest {
                timeout_ms: 15_000,
                probe_count: 2,
                ..Default::default()
            },
            principal,
        )
        .await
        .expect_err("30s segment budget vs 5s TTL");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert_eq!(
        err.params.get("field").map(String::as_str),
        Some("timeout_ms")
    );

    let reach_dispatcher = HubDiagDispatcher::new(world.hub.clone());
    let err = reach_dispatcher
        .probe(
            offline,
            ReachabilityProbeRequest {
                timeout_ms: 15_000,
                ..Default::default()
            },
            principal,
        )
        .await
        .expect_err("15s probe vs 5s TTL");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert_eq!(
        err.params.get("field").map(String::as_str),
        Some("timeout_ms")
    );

    // At the boundary (3s == ttl - 2s grace) validation passes and
    // the offline node surfaces its 404 instead.
    let err = task_dispatcher
        .throughput(
            offline,
            DiagThroughputRequest {
                duration_secs: 3,
                ..Default::default()
            },
            principal,
        )
        .await
        .expect_err("in-budget throughput reaches connectivity check");
    assert_eq!(err.code, ErrorCode::NotFound);

    // The global default is unchanged (production raises it
    // explicitly in assemble; tests keep 15s).
    assert_eq!(
        HubLimits::default().pending_ttl,
        Duration::from_secs(15),
        "HubLimits::default pending_ttl must stay 15s"
    );
}

async fn set_node_status(db: &sea_orm::DatabaseConnection, node_id: Uuid, status: &str) {
    let row = node::Entity::find_by_id(node_id)
        .one(db)
        .await
        .expect("node row")
        .expect("node exists");
    let mut active: node::ActiveModel = row.into();
    active.status = Set(status.to_owned());
    active.update(db).await.expect("status update");
}

#[tokio::test]
async fn paused_and_drain_nodes_force_suspended_quota_rules() {
    let (db, path) = migrated_temp_db().await;
    let key = generate_keypair().expect("node key");
    let (ws_id, group_id, node_id) =
        seed_ws_group_node(&db, &public_key_to_hex(&key.verifying_key())).await;
    let (tx, _rx) = broadcast::channel::<PanelEvent>(16);
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-hub-secret",
    );
    let req: relvo_panel_core::dto::route::RouteCreateRequest = serde_json::from_value(json!({
        "workspace_id": ws_id,
        "ingress_group_id": group_id,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": "18084",
        "targets": [{"host": "origin.example", "port": 443}]
    }))
    .expect("create request");
    let created = RouteService::from_state(&state)
        .create(&req, None)
        .await
        .expect("route create");
    let source = DbSnapshotSource::new(db.clone(), EPOCH);
    let suspended = i32::from(relvo_proto::v1::RouteLifecycleState::SuspendedQuota);
    let active = i32::from(relvo_proto::v1::RouteLifecycleState::Active);
    let rule_state = |snap: &NodeSnapshot| {
        snap.rules
            .iter()
            .find(|r| r.rule_id == created.id.to_string())
            .expect("rule present")
            .lifecycle_state
    };
    let snap = source.preview(node_id).await.expect("online snapshot");
    assert_eq!(rule_state(&snap), active);
    set_node_status(&db, node_id, "paused_quota").await;
    let snap = source.preview(node_id).await.expect("paused snapshot");
    assert_eq!(
        rule_state(&snap),
        suspended,
        "paused_quota forces SuspendedQuota"
    );
    assert!(
        snap.egress_policies
            .iter()
            .all(|p| p.lifecycle_state == suspended),
        "egress policies follow the same encoding"
    );
    set_node_status(&db, node_id, "drain").await;
    let snap = source.preview(node_id).await.expect("drain snapshot");
    assert_eq!(rule_state(&snap), suspended, "drain forces SuspendedQuota");
    set_node_status(&db, node_id, "online").await;
    let snap = source.preview(node_id).await.expect("restored snapshot");
    assert_eq!(rule_state(&snap), active, "online restores Active");
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn no_new_node_snapshot_withholds_undelivered_rules_only() {
    use chrono::Datelike as _;
    let (db, path) = migrated_temp_db().await;
    let key = generate_keypair().expect("node key");
    let (ws_id, group_id, node_id) =
        seed_ws_group_node(&db, &public_key_to_hex(&key.verifying_key())).await;
    let (tx, _rx) = broadcast::channel::<PanelEvent>(16);
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-hub-secret",
    );
    let svc = RouteService::from_state(&state);
    let mut ids = Vec::new();
    for port in ["18085", "18086"] {
        let req: relvo_panel_core::dto::route::RouteCreateRequest = serde_json::from_value(json!({
            "workspace_id": ws_id,
            "ingress_group_id": group_id,
            "protocol": "tcp",
            "matcher_type": "port",
            "matcher_value": port,
            "targets": [{"host": "origin.example", "port": 443}]
        }))
        .expect("create request");
        ids.push(svc.create(&req, None).await.expect("route create").id);
    }
    let (existing, brand_new) = (ids[0], ids[1]);
    // `existing` was delivered to this node (status beyond the
    // initial pending seed); `brand_new` is still pending.
    let status_row = route_node_status::Entity::find_by_id((existing, node_id))
        .one(&db)
        .await
        .expect("status row")
        .expect("seeded pending row");
    let mut active_row: route_node_status::ActiveModel = status_row.into();
    active_row.state = Set("synced".to_owned());
    active_row.applied_version = Set(1);
    active_row.update(&db).await.expect("mark delivered");
    // Node goes no_new over its limit: action no_new, limit 10,
    // current-period counted bytes 100 (day rollup at period start).
    let row = node::Entity::find_by_id(node_id)
        .one(&db)
        .await
        .expect("node row")
        .expect("node exists");
    let mut node_active: node::ActiveModel = row.into();
    node_active.over_limit_action = Set("no_new".to_owned());
    node_active.monthly_traffic_limit_bytes = Set(Some(10));
    node_active.update(&db).await.expect("no_new config");

    let now_naive = chrono::Utc::now().date_naive();
    let period_start = chrono::TimeZone::from_utc_datetime(
        &chrono::Utc,
        &now_naive
            .with_day(1)
            .expect("day 1")
            .and_hms_opt(0, 0, 0)
            .expect("midnight"),
    );
    relvo_panel_core::entity::node_traffic_rollup::ActiveModel {
        node_id: Set(node_id),
        bucket_type: Set("day".to_owned()),
        bucket_start: Set(period_start),
        nic_rx_bytes: Set(0),
        nic_tx_bytes: Set(0),
        counted_quota_bytes: Set(100),
    }
    .insert(&db)
    .await
    .expect("rollup");
    let source = DbSnapshotSource::new(db.clone(), EPOCH);
    let snap = source.preview(node_id).await.expect("no_new snapshot");
    let rule_ids: Vec<&str> = snap.rules.iter().map(|r| r.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains(&existing.to_string().as_str()),
        "delivered rule stays: {rule_ids:?}"
    );
    assert!(
        !rule_ids.contains(&brand_new.to_string().as_str()),
        "undelivered new rule withheld under no_new: {rule_ids:?}"
    );
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&path);
}
#[allow(
    clippy::too_many_lines,
    reason = "linear no_new restore scenario with DB-seeded gated baseline"
)]
#[tokio::test]
async fn no_new_restore_sweep_pushes_withheld_rule_through_pump() {
    // End-to-end restore chain over the DB-backed hub: node is
    // `no_new`-gated over its limit (agent baseline snapshot
    // withholds the undelivered rule) → traffic drops under the
    // limit → the lifecycle sweep publishes `node_quota_restored`
    // → the running pump pushes the now-ungated snapshot to the
    // still-connected fake agent, withheld rule included.
    use chrono::Datelike as _;
    use relvo_panel_core::services::lifecycle::LifecycleService;

    let (db, path) = migrated_temp_db().await;
    let key = generate_keypair().expect("node key");
    let (ws_id, group_id, node_id) =
        seed_ws_group_node(&db, &public_key_to_hex(&key.verifying_key())).await;
    let (tx, _rx) = broadcast::channel::<PanelEvent>(64);
    let mut state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx: tx.clone() }),
        "/tmp/relvo-hub-secret",
    );
    EPOCH.clone_into(&mut state.cluster_epoch);
    let svc = RouteService::from_state(&state);
    let mut ids = Vec::new();
    for port in ["18085", "18086"] {
        let req: relvo_panel_core::dto::route::RouteCreateRequest = serde_json::from_value(json!({
            "workspace_id": ws_id,
            "ingress_group_id": group_id,
            "protocol": "tcp",
            "matcher_type": "port",
            "matcher_value": port,
            "targets": [{"host": "origin.example", "port": 443}]
        }))
        .expect("create request");
        ids.push(svc.create(&req, None).await.expect("route create").id);
    }
    let (existing, brand_new) = (ids[0], ids[1]);
    // `existing` delivered (synced + applied), `brand_new` pending:
    // under no_new gating only `existing` reaches the agent.
    let status_row = route_node_status::Entity::find_by_id((existing, node_id))
        .one(&db)
        .await
        .expect("status row")
        .expect("seeded pending row");
    let mut active_row: route_node_status::ActiveModel = status_row.into();
    active_row.state = Set("synced".to_owned());
    active_row.applied_version = Set(1);
    active_row.update(&db).await.expect("mark delivered");
    // Node over its limit with the no_new action + counted bytes.
    let row = node::Entity::find_by_id(node_id)
        .one(&db)
        .await
        .expect("node row")
        .expect("node exists");
    let mut node_active: node::ActiveModel = row.into();
    node_active.over_limit_action = Set("no_new".to_owned());
    node_active.monthly_traffic_limit_bytes = Set(Some(10));
    node_active.update(&db).await.expect("no_new config");
    let now_naive = chrono::Utc::now().date_naive();
    let period_start = chrono::TimeZone::from_utc_datetime(
        &chrono::Utc,
        &now_naive
            .with_day(1)
            .expect("day 1")
            .and_hms_opt(0, 0, 0)
            .expect("midnight"),
    );
    relvo_panel_core::entity::node_traffic_rollup::ActiveModel {
        node_id: Set(node_id),
        bucket_type: Set("day".to_owned()),
        bucket_start: Set(period_start),
        nic_rx_bytes: Set(0),
        nic_tx_bytes: Set(0),
        counted_quota_bytes: Set(100),
    }
    .insert(&db)
    .await
    .expect("rollup");

    // Real DB-backed hub (DbSnapshotSource) + running pump.
    let panel_key = generate_keypair().expect("panel key");
    let hub = Hub::from_state(
        &state,
        Arc::new(Ed25519Signer::new(panel_key)),
        HubLimits::default(),
    )
    .expect("hub from_state");
    hub.start_pump().await;
    // Let the pump task reach its subscribe() before any event
    // is published on the bus (same warmup as the lag test).
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Baseline resume: gated snapshot (brand_new withheld) is
    // consumed inside connect_db_agent.
    let (_in_tx, mut out_rx) = connect_db_agent(&hub, node_id, &key).await;

    // Traffic drops under the limit; the sweep must publish the
    // restore that drives the pump push.
    relvo_panel_core::entity::node_traffic_rollup::Entity::delete_many()
        .filter(relvo_panel_core::entity::node_traffic_rollup::Column::NodeId.eq(node_id))
        .exec(&db)
        .await
        .expect("clear rollup (traffic under limit)");
    let lifecycle = LifecycleService::with_event_bus(db.clone(), Some(Arc::new(CaptureBus { tx })));
    lifecycle
        .run_sweep(chrono::Utc::now())
        .await
        .expect("sweep publishes restore");

    // The connected agent receives the ungated snapshot WITHOUT
    // reconnecting: full snapshot or delta upsert carrying the
    // previously withheld rule.
    match next_payload(&mut out_rx).await {
        Payload::FullSnapshot(full) => {
            assert!(
                full.rules
                    .iter()
                    .any(|r| r.rule_id == brand_new.to_string()),
                "restore push must include withheld rule {brand_new}: {:?}",
                full.rules.iter().map(|r| &r.rule_id).collect::<Vec<_>>()
            );
            assert!(
                full.rules.iter().any(|r| r.rule_id == existing.to_string()),
                "delivered rule stays in snapshot"
            );
        }
        Payload::SignedDeltaBatch(batch) => {
            assert!(
                batch
                    .ops
                    .iter()
                    .any(|op| {
                        matches!(&op.op, Some(DeltaOp::Rule(rule)) if rule.rule_id == brand_new.to_string())
                    }),
                "restore delta must upsert withheld rule {brand_new}: {:?}",
                batch.ops.iter().filter_map(RuleDeltaOp::rule_id).collect::<Vec<_>>()
            );
        }
        other => panic!("expected snapshot push after restore, got {other:?}"),
    }
    hub.stop_pump().await;
    db.close().await.expect("close db");
    let _ = std::fs::remove_file(&path);
}

#[path = "hub/debounce.rs"]
mod debounce;
#[path = "hub/projection.rs"]
mod projection;
#[path = "hub/signed_tunnel.rs"]
mod signed_tunnel;

#[path = "hub/burst.rs"]
mod burst;
#[path = "hub/interfaces.rs"]
mod interfaces;
#[path = "hub/user_rates.rs"]
mod user_rates;
