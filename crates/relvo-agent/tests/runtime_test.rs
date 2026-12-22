//! Runtime tests cover canonical snapshot verification against golden
//! vectors, WAL append/replay/ACK/compaction, telemetry sampling, and
//! end-to-end loopback engine updates and policy generation changes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use relvo_agent::runtime::{AgentRuntime, LinkState, RuntimeConfig};
use relvo_agent::snapshot::SnapshotStoreError;
use relvo_agent::snapshot::canonical::{
    canonical_delta, canonical_full, delta_snapshot_hash, full_snapshot_hash,
};
use relvo_agent::snapshot::state::Snapshot;
use relvo_agent::snapshot::store::{PersistRequest, SnapshotStore};
use relvo_agent::snapshot::verify::{SnapshotVerifyError, VerifyOptions, verify_full};
use relvo_agent::telemetry::{RuleMetricsRegistry, TrafficSampler};
use relvo_agent::wal::{TrafficWal, WalConfig};
use relvo_core::dns::DnsResolver;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tunnel_server::TunnelPolicy;
use relvo_crypto::ed25519::{SigningKey, VerifyingKey, generate_keypair, sign};

use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    ControlEnvelope, DnsPolicy, EgressRulePolicy, FullSnapshot, GuardPolicy, HopSpec, LegRole,
    PortMapMode, Protocol, QuotaBudgetHint, QuotaBudgetState, RouteLifecycleState, RuleDeltaOp,
    RuleSpec, SignedDeltaBatch, SyncState, TargetSpec, TrafficBatchAck, TrafficDeltaItem,
    rule_delta_op::Op,
};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{FrameCmd, RvFrameHeader};
use relvo_transport::registry::TransportRegistry;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const LOCAL: &str = "00000000-0000-7000-8000-0000000000aa";
const RULE_A: &str = "00000000-0000-7000-8000-0000000000a1";
const RULE_B: &str = "00000000-0000-7000-8000-0000000000b2";
const NODE_X: &str = "00000000-0000-7000-8000-0000000000c3";
const NODE_Y: &str = "00000000-0000-7000-8000-0000000000d4";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relvo-w102-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn panel() -> (SigningKey, VerifyingKey) {
    let key = generate_keypair().unwrap();
    (key.clone(), key.verifying_key())
}

fn sign_full(full: &mut FullSnapshot, key: &SigningKey) {
    full.snapshot_hash = full_snapshot_hash(full).to_vec();
    full.panel_signature = sign(key, &full.snapshot_hash).to_vec();
}

fn sign_delta(batch: &mut SignedDeltaBatch, key: &SigningKey) {
    batch.snapshot_hash = delta_snapshot_hash(batch).to_vec();
    batch.panel_signature = sign(key, &batch.snapshot_hash).to_vec();
}

fn minimal_rule(rule_id: &str, version: u64) -> RuleSpec {
    RuleSpec {
        rule_id: rule_id.to_owned(),
        user_id: "user-1".to_owned(),
        version,
        lifecycle_state: i32::from(RouteLifecycleState::Active),
        ..Default::default()
    }
}

fn full_with_epoch(epoch: &str, version: u64, rules: Vec<RuleSpec>) -> FullSnapshot {
    FullSnapshot {
        cluster_epoch: epoch.to_owned(),
        config_version: version,
        rules,
        issued_at_unix: now_unix(),
        ..Default::default()
    }
}

// ---------- canonical golden vectors (hand-built expected bytes) ----------

fn f4(number: u32) -> [u8; 4] {
    number.to_be_bytes()
}

fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

fn fld(number: u32, value: &[u8]) -> Vec<u8> {
    let mut out = f4(number).to_vec();
    out.extend_from_slice(value);
    out
}

#[test]
fn runtime_canonical_delta_golden_bytes() {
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
            op: Some(Op::Rule(rule)),
        }],
        required_extensions: vec!["zeta".to_owned(), "alpha".to_owned(), "alpha".to_owned()],
        // Excluded fields must not leak into canonical bytes.
        snapshot_hash: vec![9; 32],
        panel_signature: vec![7; 64],
        issued_at_unix: 12345,
    };

    // Hand-built expectation (field:u32be prefix, u32be lengths).
    let mut hop_ext_canon = f4(2).to_vec();
    hop_ext_canon.extend(lp(b"akey"));
    hop_ext_canon.extend(lp(&[1]));
    hop_ext_canon.extend(lp(b"bkey"));
    hop_ext_canon.extend(lp(&[2]));
    let mut hop = Vec::new();
    hop.extend(fld(2, &lp(b"n1")));
    hop.extend(fld(3, &lp(b"tls")));
    hop.extend(fld(4, &lp(b"h:443")));
    // optional grant_id present-but-empty is encoded (len 0).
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
    // base_version 0 is the proto3 default: omitted.
    expected.extend(fld(3, &1_u64.to_be_bytes()));
    let mut ops_field = f4(1).to_vec();
    ops_field.extend(lp(&op));
    expected.extend(fld(4, &ops_field));
    // required_extensions sorted + deduped: alpha, zeta.
    let mut req = f4(2).to_vec();
    req.extend(lp(b"alpha"));
    req.extend(lp(b"zeta"));
    expected.extend(fld(8, &req));

    assert_eq!(canonical_delta(&batch), expected);
}

#[test]
fn runtime_canonical_full_hash_golden_domain() {
    let full = FullSnapshot {
        cluster_epoch: "ep".to_owned(),
        config_version: 7,
        rules: vec![minimal_rule(RULE_A, 3)],
        snapshot_hash: vec![1; 32],
        panel_signature: vec![2; 64],
        issued_at_unix: 999,
        ..Default::default()
    };
    let mut hasher = Sha256::new();
    hasher.update(b"relvo-v1|snapshot|");
    hasher.update(2_u32.to_be_bytes()); // len("ep")
    hasher.update(b"ep");
    hasher.update(b"|full\n");
    hasher.update(canonical_full(&full));
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(full_snapshot_hash(&full), expected);
    // Excluded fields never change the hash.
    let mut altered = full.clone();
    altered.snapshot_hash = vec![8; 32];
    altered.panel_signature = vec![9; 64];
    altered.issued_at_unix = 42;
    assert_eq!(full_snapshot_hash(&altered), expected);
}

// ---------- verification rejections ----------

#[test]
fn runtime_verify_rejects_tampered_and_empty_epoch() {
    let (key, verifying) = panel();
    let options = VerifyOptions::default();
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &key);
    assert!(verify_full(&full, &verifying, &options, now_unix()).is_ok());

    let mut tampered_sig = full.clone();
    tampered_sig.panel_signature[0] ^= 0xff;
    assert!(matches!(
        verify_full(&tampered_sig, &verifying, &options, now_unix()),
        Err(SnapshotVerifyError::InvalidPanelSignature)
    ));

    let mut tampered_content = full.clone();
    tampered_content.rules[0].user_id = "attacker".to_owned();
    assert!(matches!(
        verify_full(&tampered_content, &verifying, &options, now_unix()),
        Err(SnapshotVerifyError::SnapshotHashMismatch)
    ));

    let mut empty_epoch = full.clone();
    empty_epoch.cluster_epoch = String::new();
    assert!(matches!(
        verify_full(&empty_epoch, &verifying, &options, now_unix()),
        Err(SnapshotVerifyError::EmptyClusterEpoch)
    ));

    let mut stale = full.clone();
    stale.issued_at_unix = now_unix() - 100_000;
    assert!(matches!(
        verify_full(&stale, &verifying, &options, now_unix()),
        Err(SnapshotVerifyError::StaleIssuedAt { .. })
    ));
}

#[test]
fn runtime_verify_rejects_unknown_required_extension() {
    let (key, verifying) = panel();
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    full.required_extensions = vec!["future_ext".to_owned()];
    sign_full(&mut full, &key);
    let options = VerifyOptions::default();
    assert!(matches!(
        verify_full(&full, &verifying, &options, now_unix()),
        Err(SnapshotVerifyError::UnknownRequiredExtension(_))
    ));
    let known = VerifyOptions {
        known_extensions: HashSet::from(["future_ext".to_owned()]),
        ..VerifyOptions::default()
    };
    assert!(verify_full(&full, &verifying, &known, now_unix()).is_ok());
}

// ---------- store monotonicity + persistence ----------

fn delta_op_upsert(rule: RuleSpec) -> RuleDeltaOp {
    RuleDeltaOp {
        op: Some(Op::Rule(rule)),
    }
}

#[test]
fn runtime_store_monotonicity_and_replay() {
    let (key, verifying) = panel();
    let store = SnapshotStore::new(verifying, VerifyOptions::default());
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &key);
    let first = store.apply_full(&full, now_unix()).unwrap();
    assert!(first.changed);
    let again = store.apply_full(&full, now_unix()).unwrap();
    assert!(!again.changed, "identical redelivery is idempotent");

    let mut older = full_with_epoch("epoch-1", 0, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut older, &key);
    assert!(
        store.apply_full(&older, now_unix()).is_err(),
        "stale version"
    );

    let mut conflict = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_B, 1)]);
    sign_full(&mut conflict, &key);
    assert!(
        store.apply_full(&conflict, now_unix()).is_err(),
        "same version, different hash"
    );

    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![delta_op_upsert(minimal_rule(RULE_A, 2))],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &key);
    let applied = store.apply_delta(&delta, now_unix()).unwrap();
    assert!(applied.changed);
    assert_eq!(applied.generation.config_version, 2);
    let replay = store.apply_delta(&delta, now_unix()).unwrap();
    assert!(!replay.changed, "superseded delta replay is idempotent");

    let mut gap = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 9,
        target_version: 10,
        ops: vec![],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut gap, &key);
    assert!(store.apply_delta(&gap, now_unix()).is_err(), "version gap");

    let mut wrong_epoch = SignedDeltaBatch {
        cluster_epoch: "epoch-2".to_owned(),
        base_version: 2,
        target_version: 3,
        ops: vec![],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut wrong_epoch, &key);
    assert!(
        store.apply_delta(&wrong_epoch, now_unix()).is_err(),
        "epoch change via delta"
    );

    // Epoch rotation via full snapshot is accepted at any version.
    let mut rotated = full_with_epoch("epoch-2", 1, vec![minimal_rule(RULE_B, 1)]);
    sign_full(&mut rotated, &key);
    let rotated_applied = store.apply_full(&rotated, now_unix()).unwrap();
    assert!(rotated_applied.changed);
    assert_eq!(rotated_applied.generation.cluster_epoch, "epoch-2");
}

#[test]
fn runtime_store_persist_roundtrip_and_corrupt_tail() {
    let dir = temp_dir("snapshot-persist");
    let (key, verifying) = panel();
    let path = dir.join("snapshot.wal");
    let store = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &key);
    let outcome = store.apply_full(&full, now_unix()).unwrap();
    store.persist(&outcome.persist).unwrap();
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![delta_op_upsert(minimal_rule(RULE_A, 2))],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &key);
    let outcome = store.apply_delta(&delta, now_unix()).unwrap();
    match &outcome.persist {
        PersistRequest::Delta(_) => {}
        other => panic!("expected delta persist request, got {other:?}"),
    }
    store.persist(&outcome.persist).unwrap();

    let reopened =
        SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let loaded = reopened.load_persisted().unwrap().unwrap();
    assert_eq!(loaded.config_version, 2);
    assert_eq!(loaded.rules[&Uuid::parse_str(RULE_A).unwrap()].version, 2);

    // Torn append tail: truncated on recovery, state intact.
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(&[0, 0, 0, 9, 1, 2]).unwrap();
    }
    let reopened2 =
        SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let loaded2 = reopened2.load_persisted().unwrap().unwrap();
    assert_eq!(loaded2.config_version, 2);

    // Complete corrupt frame: fail closed.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[10] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let reopened3 = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path);
    assert!(matches!(
        reopened3.load_persisted(),
        Err(SnapshotStoreError::CorruptPersisted(_))
    ));
}

#[test]
fn runtime_store_persist_corrupt_fails_closed() {
    // A persisted log signed by a *different* panel key must fail
    // verification on replay (never silently adopt local state).
    let dir = temp_dir("snapshot-corrupt");
    let (key, verifying) = panel();
    let path = dir.join("snapshot.wal");
    let store = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &key);
    let outcome = store.apply_full(&full, now_unix()).unwrap();
    store.persist(&outcome.persist).unwrap();
    let (_, other_verifying) = panel();
    let wrong = SnapshotStore::with_persist_path(other_verifying, VerifyOptions::default(), path);
    assert!(wrong.load_persisted().is_err());
}

// ---------- WAL ----------

fn wal_item(rule: &str, leg: i32, raw_in: u64, hour: i64) -> TrafficDeltaItem {
    TrafficDeltaItem {
        rule_id: rule.to_owned(),
        user_id: "user-1".to_owned(),
        leg_role: leg,
        raw_in,
        period_hour_unix: hour,
        ..Default::default()
    }
}

#[test]
fn runtime_wal_append_replay_ack_and_seq_never_reused() {
    let dir = temp_dir("wal-basic");
    let path = dir.join("traffic.wal");
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    let first = wal
        .append_batch(
            "node-1",
            vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 10, 100)],
            100,
        )
        .unwrap();
    let second = wal
        .append_batch(
            "node-1",
            vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 20, 200)],
            200,
        )
        .unwrap();
    assert_eq!((first.seq_id, second.seq_id), (1, 2));
    assert_eq!(wal.min_retained_seq_id(), 1);

    // Partial ACK retains the batch (dedup-safe whole resend).
    assert!(
        !wal.ack(&TrafficBatchAck {
            seq_id: 1,
            accepted_items: 0,
            ..Default::default()
        })
        .unwrap()
    );
    assert_eq!(wal.pending_count(), 2);
    // Full ACK deletes.
    assert!(
        wal.ack(&TrafficBatchAck {
            seq_id: 1,
            accepted_items: 1,
            ..Default::default()
        })
        .unwrap()
    );
    assert!(
        !wal.ack(&TrafficBatchAck {
            seq_id: 1,
            accepted_items: 1,
            ..Default::default()
        })
        .unwrap()
    );
    assert_eq!(wal.min_retained_seq_id(), 2);

    drop(wal);
    let reopened = TrafficWal::open(&path, WalConfig::default()).unwrap();
    let pending = reopened.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].seq_id, 2);
    let third = reopened
        .append_batch(
            "node-1",
            vec![wal_item(RULE_B, i32::from(LegRole::Relay), 5, 300)],
            300,
        )
        .unwrap();
    assert_eq!(third.seq_id, 3, "seq ids are never reused");
}

#[test]
fn runtime_wal_compaction_merges_disjoint_unsent_keys_never_sent() {
    let dir = temp_dir("wal-compact");
    let path = dir.join("traffic.wal");
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    let ingress = i32::from(LegRole::Ingress);
    let sent_batch = wal
        .append_batch("node-1", vec![wal_item(RULE_A, ingress, 100, 1)], 1)
        .unwrap();
    let b = wal
        .append_batch("node-1", vec![wal_item(RULE_A, ingress, 10, 2)], 2)
        .unwrap();
    let c = wal
        .append_batch("node-1", vec![wal_item(RULE_B, ingress, 5, 3)], 3)
        .unwrap();
    let d = wal
        .append_batch("node-1", vec![wal_item(RULE_A, ingress, 7, 3600)], 3600)
        .unwrap();
    assert!(wal.mark_sent(sent_batch.seq_id).unwrap());
    // Young batches are not compacted.
    let young = wal.compact(100).unwrap();
    assert_eq!(young.packed_slots, 0);

    let outcome = wal.compact(4201).unwrap();
    assert_eq!(outcome.packed_slots, 2);
    assert_eq!(wal.pending_count(), 2);
    let merged_seq = b.seq_id;
    assert_eq!(wal.next_seq_id(), d.seq_id + 1);
    // The sent singleton stays separate. The delivery page preserves
    // every original timestamp and rule/leg/hour counter verbatim.
    let expected_next = d.seq_id + 1;
    assert_eq!(wal.pending(), [sent_batch.clone(), b, c, d]);
    assert!(wal.is_sent(sent_batch.seq_id));
    assert!(
        !wal.ack(&TrafficBatchAck {
            seq_id: merged_seq,
            accepted_items: 3,
            ..Default::default()
        })
        .unwrap(),
        "a page cannot be acknowledged before handoff"
    );
    assert!(wal.mark_sent(merged_seq).unwrap());

    // After compaction rewrite, ACK + restart still never reuses seqs.
    assert!(
        wal.ack(&TrafficBatchAck {
            seq_id: merged_seq,
            accepted_items: 3,
            ..Default::default()
        })
        .unwrap()
    );
    drop(wal);
    let reopened = TrafficWal::open(&path, WalConfig::default()).unwrap();
    let next = reopened
        .append_batch("node-1", vec![wal_item(RULE_A, ingress, 1, 4300)], 4300)
        .unwrap();
    assert_eq!(next.seq_id, expected_next);
    assert_eq!(reopened.pending(), [sent_batch, next]);
}

#[test]
fn runtime_wal_torn_tail_truncated_corrupt_frame_refused() {
    let dir = temp_dir("wal-torn");
    let path = dir.join("traffic.wal");
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    wal.append_batch(
        "node-1",
        vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 10, 100)],
        100,
    )
    .unwrap();
    drop(wal);
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(&[0, 0, 0, 9, 1, 2]).unwrap();
    }
    let reopened = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(
        reopened.pending_count(),
        1,
        "complete batch survives torn tail"
    );
    drop(reopened);

    let mut bytes = std::fs::read(&path).unwrap();
    bytes[10] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    assert!(TrafficWal::open(&path, WalConfig::default()).is_err());
}

#[test]
fn runtime_wal_full_fails_closed() {
    let dir = temp_dir("wal-full");
    let path = dir.join("traffic.wal");
    let config = WalConfig {
        max_pending_batches: 1,
        ..WalConfig::default()
    };
    let wal = TrafficWal::open(&path, config).unwrap();
    wal.append_batch(
        "node-1",
        vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 10, 100)],
        100,
    )
    .unwrap();
    assert!(
        wal.append_batch(
            "node-1",
            vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 10, 200)],
            200,
        )
        .is_err()
    );
    assert_eq!(
        wal.pending_count(),
        1,
        "nothing silently dropped or overwritten"
    );
}

// ---------- sampler + leg role ----------

#[test]
fn runtime_sampler_nonzero_only_leg_role_and_recredit() {
    let registry = Arc::new(RuleMetricsRegistry::new());
    let local = Uuid::parse_str(LOCAL).unwrap();
    let sampler = TrafficSampler::new(local, registry.clone());
    let rule_a = Uuid::parse_str(RULE_A).unwrap();
    let rule_b = Uuid::parse_str(RULE_B).unwrap();
    let metrics = registry.metrics_for(rule_a);
    metrics.raw_in.add(10);
    metrics.wire_rx.add(3);
    metrics.diag_bytes.add(2);
    let sources = vec![
        (rule_a, "user-1".to_owned(), i32::from(LegRole::Ingress)),
        (rule_b, "user-2".to_owned(), i32::from(LegRole::Relay)),
    ];
    let items = sampler.sample_rules(&sources, 3700);
    assert_eq!(items.len(), 1, "zero rule produces no item");
    assert_eq!(items[0].leg_role, i32::from(LegRole::Ingress));
    assert_eq!(items[0].period_hour_unix, 3700);
    assert_eq!(items[0].raw_in, 10);
    assert!(
        sampler.sample_rules(&sources, 3700).is_empty(),
        "second drain empty"
    );
    sampler.recredit(&items);
    let again = sampler.sample_rules(&sources, 3700);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].raw_in, 10);
}

#[test]
fn runtime_snapshot_leg_role_derivation() {
    let mut hops = Vec::new();
    for (index, node) in [NODE_X, LOCAL, NODE_Y].iter().enumerate() {
        hops.push(HopSpec {
            hop_index: u32::try_from(index).unwrap(),
            node_id: (*node).to_owned(),
            ..Default::default()
        });
    }
    let mut rule = minimal_rule(RULE_A, 1);
    rule.hops = hops;
    let mut rules = BTreeMap::new();
    rules.insert(Uuid::parse_str(RULE_A).unwrap(), rule);
    let snapshot = Snapshot {
        cluster_epoch: "e".to_owned(),
        config_version: 1,
        snapshot_hash: [0; 32],
        issued_at_unix: 0,
        rules,
        egress: BTreeMap::new(),
    };
    let rule_id = Uuid::parse_str(RULE_A).unwrap();
    for node in [NODE_X, LOCAL, NODE_Y] {
        assert_eq!(
            snapshot.rule_leg_role(rule_id, Uuid::parse_str(node).unwrap()),
            i32::from(LegRole::Unspecified),
            "a hop index is not a role assignment"
        );
    }
}

// ---------- runtime end-to-end (loopback) ----------

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// Core SSRF policy always blocks loopback targets, so the echo
/// *target* is this host's LAN IP (private, allowed with
/// `allow_private_lan`); the rule listener and test client stay on
/// loopback. UDP `connect` only selects a route — no traffic is sent.
fn local_lan_ip() -> String {
    // The dedicated namespace has only lo and no default route. Its
    // validated fixture maps this address to the local echo service.
    if std::env::var_os("RELVO_TEST_NETNS").is_some() {
        retirement::assert_isolated();
        return "198.18.0.1".to_owned();
    }
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("8.8.8.8:80").unwrap();
    socket.local_addr().unwrap().ip().to_string()
}

async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn direct_rule(listen_port: u16, echo_port: u16, version: u64) -> RuleSpec {
    RuleSpec {
        rule_id: RULE_A.to_owned(),
        user_id: "user-1".to_owned(),
        version,
        lifecycle_state: i32::from(RouteLifecycleState::Active),
        protocol: i32::from(Protocol::Tcp),
        listen_addr: "127.0.0.1".to_owned(),
        listen_port_start: u32::from(listen_port),
        listen_port_end: u32::from(listen_port),
        port_map_mode: i32::from(PortMapMode::PortToPort),
        cutoff_mode: i32::from(relvo_proto::v1::CutoffMode::KeepExisting),
        targets: vec![TargetSpec {
            host: local_lan_ip(),
            port: u32::from(echo_port),
            weight: 1,
            dns_policy: i32::from(DnsPolicy::System),
            allow_private_lan: true,
        }],
        ..Default::default()
    }
}

struct TestRuntime {
    runtime: AgentRuntime,
    signing: SigningKey,
    sink: Arc<Mutex<Vec<ControlEnvelope>>>,
    link: Arc<LinkState>,
}

#[test]
fn signed_directional_rates_recompile_when_only_one_direction_changes() {
    use relvo_agent::runtime::compile::{CompileParams, RuleCache, compile_snapshot};
    use relvo_agent::snapshot::state::apply_full;

    let (signing, verifying) = panel();
    let mut cache = RuleCache::new();
    let params = CompileParams {
        metrics_for: &|_| Arc::new(RuleMetrics::default()),
        direct_options: relvo_core::sockopt::SocketOptions::default(),
    };
    let mut spec = RuleSpec {
        protocol: Protocol::Tcp.into(),
        listen_addr: "127.0.0.1".into(),
        listen_port_start: 2020,
        listen_port_end: 2020,
        port_map_mode: PortMapMode::PortToPort.into(),
        targets: vec![TargetSpec {
            host: "example.org".into(),
            port: 443,
            weight: 1,
            ..Default::default()
        }],
        ..minimal_rule(RULE_A, 1)
    };
    for (version, up, down) in [(1, 100, 200), (2, 100, 300), (3, 0, 300), (4, 90, 90)] {
        spec.version = version;
        spec.rate_limit
            .get_or_insert_default()
            .set_byte_rates(up, down);
        let mut full = full_with_epoch("rates", version, vec![spec.clone()]);
        sign_full(&mut full, &signing);
        let hash = verify_full(&full, &verifying, &VerifyOptions::default(), now_unix()).unwrap();
        let view = apply_full(None, &full, hash).unwrap();
        let compiled = compile_snapshot(&view.generation, &params, &mut cache);
        let rule = &compiled.rules[0];
        assert_eq!(rule.version, version);
        assert_eq!(
            (
                rule.tcp.rate_up_bytes_per_sec,
                rule.tcp.rate_down_bytes_per_sec
            ),
            (up, down)
        );
    }
}

#[path = "runtime/direct_targets.rs"]
mod direct_targets;
#[path = "runtime/epoch_guard.rs"]
mod epoch_guard;
#[path = "runtime/exact_sni.rs"]
mod exact_sni;
#[path = "runtime/offline.rs"]
mod offline;
#[path = "runtime/periodic_billing.rs"]
mod periodic_billing;
#[path = "runtime/retirement.rs"]
mod retirement;
#[path = "runtime/udp_metrics.rs"]
mod udp_metrics;

fn test_runtime(dir: PathBuf) -> TestRuntime {
    let (signing, verifying) = panel();
    let config = RuntimeConfig::new(Uuid::parse_str(LOCAL).unwrap(), verifying, dir);
    test_runtime_with_config(signing, config)
}

fn test_runtime_with_config(signing: SigningKey, config: RuntimeConfig) -> TestRuntime {
    test_runtime_with_registry(signing, config, TransportRegistry::new())
}

fn test_runtime_with_registry(
    signing: SigningKey,
    config: RuntimeConfig,
    transports: TransportRegistry,
) -> TestRuntime {
    let sink: Arc<Mutex<Vec<ControlEnvelope>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = sink.clone();
    let sink_fn: Arc<dyn Fn(ControlEnvelope) + Send + Sync> =
        Arc::new(move |env| captured.lock().unwrap().push(env));
    let link = Arc::new(LinkState::new());
    let runtime = AgentRuntime::new(
        config,
        Arc::new(transports),
        Arc::new(DnsResolver::new().unwrap()),
        Arc::new(PipePool::new(16, 65_536)),
        sink_fn,
        link.clone(),
    )
    .unwrap();
    TestRuntime {
        runtime,
        signing,
        sink,
        link,
    }
}

async fn echo_roundtrip(port: u16, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines, reason = "end-to-end scenario sequence")]
async fn runtime_full_snapshot_binds_loopback_and_flushes_traffic() {
    let dir = temp_dir("runtime-e2e");
    let mut harness = test_runtime(dir);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut full = full_with_epoch("epoch-1", 1, vec![direct_rule(listen_port, echo_port, 1)]);
    sign_full(&mut full, &harness.signing);
    let now = now_unix();
    let report = harness
        .runtime
        .apply_full_snapshot(&full, now)
        .await
        .unwrap();
    assert!(report.changed);
    assert_eq!(report.statuses.len(), 1);
    assert_eq!(
        report.statuses[0].sync_state,
        i32::from(SyncState::Applied),
        "statuses: {:?}",
        report.statuses
    );
    assert_eq!(
        report.statuses[0].actual_listen_port,
        u32::from(listen_port)
    );

    let echoed = echo_roundtrip(listen_port, b"hello-w102").await;
    assert_eq!(echoed, b"hello-w102");
    tokio::time::sleep(Duration::from_millis(200)).await;

    harness.link.set_connected(true, now);
    let flushed = harness
        .runtime
        .flush_traffic(now_unix(), true)
        .await
        .unwrap();
    assert!(flushed.sent, "connected flush sends and marks sent");
    let seq_id = flushed.report_seq_id.expect("wal seq");
    assert_eq!(harness.runtime.wal().pending_count(), 1);
    assert!(harness.runtime.wal().is_sent(seq_id));

    let envelopes = harness.sink.lock().unwrap().clone();
    let traffic_env = envelopes
        .iter()
        .find(|env| matches!(env.payload, Some(Payload::TrafficBatchReport(_))))
        .expect("traffic envelope sent");
    let Some(Payload::TrafficBatchReport(report)) = &traffic_env.payload else {
        unreachable!()
    };
    assert_eq!(report.seq_id, seq_id);
    assert!(
        report
            .items
            .iter()
            .any(|item| item.raw_in >= 10 && item.leg_role == i32::from(LegRole::Ingress)),
        "ingress raw counters flow: {:?}",
        report.items
    );
    let accepted = u32::try_from(report.items.len()).unwrap();
    assert!(
        harness
            .runtime
            .on_traffic_ack(&TrafficBatchAck {
                seq_id,
                accepted_items: accepted,
                ..Default::default()
            })
            .unwrap()
    );
    assert_eq!(harness.runtime.wal().pending_count(), 0);

    // Signed delta moves the listener to a new port.
    let listen2 = free_port().await;
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![delta_op_upsert(direct_rule(listen2, echo_port, 2))],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &harness.signing);
    let delta_report = harness
        .runtime
        .apply_delta_batch(&delta, now_unix())
        .await
        .unwrap();
    assert!(delta_report.changed);
    assert_eq!(
        delta_report.statuses[0].actual_listen_port,
        u32::from(listen2)
    );
    assert_eq!(echo_roundtrip(listen2, b"second").await, b"second");

    // Tampered delta is rejected whole and the generation is unchanged.
    let mut tampered = delta.clone();
    let Some(Op::Rule(rule)) = tampered.ops[0].op.as_mut() else {
        panic!("expected a rule upsert");
    };
    rule.rule_id = RULE_B.to_owned();
    let version_before = harness.runtime.current_snapshot().unwrap().config_version;
    assert!(matches!(
        harness
            .runtime
            .apply_delta_batch(&tampered, now_unix())
            .await,
        Err(relvo_agent::runtime::RuntimeError::Snapshot(
            SnapshotStoreError::Verify(SnapshotVerifyError::SnapshotHashMismatch)
        ))
    ));
    assert_eq!(
        harness.runtime.current_snapshot().unwrap().config_version,
        version_before
    );
    harness.runtime.shutdown_and_flush().await.unwrap();
}

#[test]
fn runtime_metrics_shape_and_quota_hint_monotonicity() {
    let dir = temp_dir("runtime-metrics");
    let mut harness = test_runtime(dir);
    let rule_id = Uuid::parse_str(RULE_A).unwrap();
    let metrics: Arc<RuleMetrics> = harness.runtime.metrics_for(rule_id);
    metrics.active_conns.add(2);
    let collected = harness.runtime.collect_metrics(now_unix());
    assert_eq!(collected.node_id, LOCAL);
    assert_eq!(collected.active_tcp_conns, 2);
    assert_eq!(collected.active_udp_sessions, 0);
    assert_eq!(collected.agent_version, env!("CARGO_PKG_VERSION"));

    let soft = QuotaBudgetHint {
        user_id: "user-1".to_owned(),
        budget_state: i32::from(QuotaBudgetState::SoftWarning),
        version: 5,
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    let outcome = harness.runtime.on_quota_hint(&soft);
    assert!(outcome.accepted);
    assert!(harness.runtime.early_flush_pending());
    let replay = harness.runtime.on_quota_hint(&soft);
    assert!(!replay.accepted, "non-monotonic hint version ignored");
    for invalid in [
        QuotaBudgetHint {
            version: 0,
            ..soft.clone()
        },
        QuotaBudgetHint {
            version: 6,
            issued_at_unix: 0,
            ..soft.clone()
        },
        QuotaBudgetHint {
            version: 6,
            budget_state: 0,
            ..soft.clone()
        },
        QuotaBudgetHint {
            version: 6,
            budget_state: 99,
            ..soft.clone()
        },
    ] {
        assert!(!harness.runtime.on_quota_hint(&invalid).accepted);
    }
    assert!(
        harness
            .runtime
            .on_quota_hint(&QuotaBudgetHint { version: 6, ..soft })
            .accepted
    );
    let _ = &mut harness.runtime;
}

// ---------- Tunnel policy, snapshot persistence, and traffic accounting ----------

fn local_stage(rule: &mut RuleSpec) {
    rule.tunnel_direction = relvo_proto::v1::TunnelDirection::Forward.into();
    for hop in &mut rule.hops {
        hop.origin = relvo_proto::v1::NodeOrigin::Local.into();
    }
    rule.pro_extensions.insert(
        relvo_proto::stage::CAPABILITY.into(),
        relvo_proto::stage::Stage {
            plan: [9; 16],
            remaining: 1,
        }
        .encode(),
    );
}

fn relay_frame(rule: &str) -> RvFrameHeader {
    RvFrameHeader {
        rule_id: Uuid::parse_str(rule).unwrap(),
        cmd: FrameCmd::TcpConnect,
        plan: Some([9; 16]),
        target: "127.0.0.1:9".to_owned(),
        flags: 0,
        hop_ttl: 1,
        grant: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "factory-rotate plus stale-uninstall halves"
)]
async fn runtime_tunnel_rotation_rebuilds_or_goes_stale() {
    // Factory path: rotation rebuilds policy; deleted rule stops serving.
    let dir = temp_dir("runtime-rotate");
    let (signing, verifying) = panel();
    let mut cfg = RuntimeConfig::new(Uuid::parse_str(LOCAL).unwrap(), verifying, dir);
    cfg.tunnel_listens.push(relvo_core::ListenerConfig {
        scheme: "tls".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    });
    let mut harness = test_runtime_with_config(signing, cfg);
    let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let builds_in_factory = builds.clone();
    let factory: Arc<dyn Fn() -> Option<(TransportRegistry, DnsResolver)> + Send + Sync> =
        Arc::new(move || {
            builds_in_factory.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            DnsResolver::new()
                .ok()
                .map(|dns| (TransportRegistry::new(), dns))
        });
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut full = full_with_epoch(
        "epoch-1",
        1,
        vec![{
            let mut r = direct_rule(listen_port, echo_port, 1);
            r.hops = [LOCAL, NODE_X]
                .into_iter()
                .enumerate()
                .map(|(i, node)| HopSpec {
                    hop_index: u32::try_from(i).unwrap(),
                    node_id: node.to_owned(),
                    scheme: "tls".to_owned(),
                    endpoint: "x.invalid:443".to_owned(),
                    ..Default::default()
                })
                .collect();
            r.tunnel_assignment = Some(relvo_proto::v1::TunnelAssignment {
                recipient_node_id: LOCAL.into(),
                role: relvo_proto::v1::TunnelRole::Relay.into(),
                hop_index: Some(0),
                predecessor_node_ids: vec![NODE_Y.into()],
            });
            r
        }],
    );
    local_stage(&mut full.rules[0]);
    full.required_extensions
        .push(relvo_proto::stage::CAPABILITY.into());
    full.required_extensions
        .push(relvo_proto::SIGNED_TUNNEL_ROLE_CAPABILITY.into());
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    harness
        .runtime
        .install_tunnel_server_with_factory(factory)
        .expect("factory installs");
    assert!(!harness.runtime.tunnel_stale());
    let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mut frame = relay_frame(RULE_A);
    frame.target = format!("{}:{echo_port}", local_lan_ip());
    let installed = harness.runtime.tunnel_policy().expect("policy installed");
    assert!(
        installed
            .relay_on("tls", peer, Some(Uuid::parse_str(NODE_Y).unwrap()), &frame)
            .is_some()
    );
    // Delta deletes the rule (via full v2 without it: engine direct rule with hops would fail compile anyway, use full replace).
    let mut full2 = full_with_epoch("epoch-1", 2, vec![]);
    sign_full(&mut full2, &harness.signing);
    let report = harness
        .runtime
        .apply_full_snapshot(&full2, now_unix())
        .await
        .unwrap();
    assert!(
        report.tunnel_rotated,
        "factory rebuild rotates on changed generation"
    );
    assert!(!report.tunnel_stale);
    assert!(builds.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    let rotated = harness
        .runtime
        .tunnel_policy()
        .expect("rotated policy present");
    assert!(
        rotated
            .relay_on("tls", peer, Some(Uuid::parse_str(NODE_Y).unwrap()), &frame)
            .is_none(),
        "deleted rule cannot keep serving"
    );
    assert!(!harness.runtime.tunnel_stale());

    // No-factory (one-shot install) path: changed generation must
    // loudly go stale and uninstall, never present superseded as current.
    let dir2 = temp_dir("runtime-stale");
    let mut harness2 = test_runtime(dir2);
    let mut full3 = full_with_epoch("epoch-1", 1, vec![direct_rule(listen_port, echo_port, 1)]);
    sign_full(&mut full3, &harness2.signing);
    harness2
        .runtime
        .apply_full_snapshot(&full3, now_unix())
        .await
        .unwrap();
    harness2
        .runtime
        .install_tunnel_server(TransportRegistry::new(), DnsResolver::new().unwrap());
    assert!(harness2.runtime.tunnel_policy().is_some());
    let mut full4 = full_with_epoch("epoch-1", 2, vec![]);
    sign_full(&mut full4, &harness2.signing);
    let report2 = harness2
        .runtime
        .apply_full_snapshot(&full4, now_unix())
        .await
        .unwrap();
    assert!(
        report2.tunnel_stale,
        "no factory: stale is surfaced on apply report"
    );
    assert!(harness2.runtime.tunnel_stale());
    assert!(
        harness2.runtime.tunnel_policy().is_none(),
        "superseded generation never presented as current"
    );
    assert!(harness2.runtime.tunnel_server().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_persist_order_full_then_delta_survives() {
    let dir = temp_dir("runtime-persist-order");
    let mut harness = test_runtime(dir.clone());
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut full = full_with_epoch("epoch-1", 1, vec![direct_rule(listen_port, echo_port, 1)]);
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![delta_op_upsert(direct_rule(listen_port, echo_port, 2))],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &harness.signing);
    harness
        .runtime
        .apply_delta_batch(&delta, now_unix())
        .await
        .unwrap();
    // Poll reopen until the ordered persist pump drains.
    let (_, verifying) = (harness.signing.clone(), harness.signing.verifying_key());
    let path = dir.join("snapshot.wal");
    let mut loaded_version = 0;
    for _ in 0..100 {
        let store =
            SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
        if let Ok(Some(loaded_gen)) = store.load_persisted() {
            loaded_version = loaded_gen.config_version;
            if loaded_version == 2 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        loaded_version, 2,
        "delta generation survives Full+Delta back-to-back"
    );
}

#[test]
fn runtime_persist_old_full_after_newer_delta_no_regression() {
    let dir = temp_dir("persist-guard");
    let (key, verifying) = panel();
    let path = dir.join("snapshot.wal");
    let store = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &key);
    let out1 = store.apply_full(&full, now_unix()).unwrap();
    store.persist(&out1.persist).unwrap();
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![delta_op_upsert(minimal_rule(RULE_A, 2))],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &key);
    let out2 = store.apply_delta(&delta, now_unix()).unwrap();
    store.persist(&out2.persist).unwrap();
    // Stale full persist request must be skipped by the sequence guard.
    store.persist(&out1.persist).unwrap();
    let reopened = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path);
    let loaded = reopened.load_persisted().unwrap().expect("state");
    assert_eq!(loaded.config_version, 2);
    assert_eq!(loaded.rules[&Uuid::parse_str(RULE_A).unwrap()].version, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_deleted_rule_traffic_drained_to_wal() {
    let dir = temp_dir("runtime-delete-drain");
    let mut harness = test_runtime(dir);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut full = full_with_epoch("epoch-1", 1, vec![direct_rule(listen_port, echo_port, 1)]);
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    let rule_id = Uuid::parse_str(RULE_A).unwrap();
    let metrics = harness.runtime.metrics_for(rule_id);
    metrics.raw_in.add(77);
    metrics.raw_out.add(11);
    // No flush: delta deletes the rule outright.
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![RuleDeltaOp {
            op: Some(Op::DeleteRule(RULE_A.to_owned())),
        }],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &harness.signing);
    harness
        .runtime
        .apply_delta_batch(&delta, now_unix())
        .await
        .unwrap();
    let pending = harness.runtime.wal().pending();
    assert_eq!(
        pending.len(),
        1,
        "outgoing traffic force-drained to WAL before swap"
    );
    assert_eq!(pending[0].items[0].raw_in, 77);
    assert_eq!(pending[0].items[0].raw_out, 11);
    assert_eq!(pending[0].items[0].user_id, "user-1");
    assert_eq!(pending[0].items[0].leg_role, i32::from(LegRole::Ingress));
    assert!(
        harness.runtime.registry().get(rule_id).is_none(),
        "deleted rule arc evicted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_hostname_target_compiles_without_dns() {
    let dir = temp_dir("runtime-hostname");
    let mut harness = test_runtime(dir);
    let listen_port = free_port().await;
    let mut rule = direct_rule(listen_port, 9, 1);
    rule.targets[0].host = "nonexistent.invalid".to_owned();
    let mut full = full_with_epoch("epoch-1", 1, vec![rule]);
    sign_full(&mut full, &harness.signing);
    let report = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert_eq!(
        report.statuses[0].sync_state,
        i32::from(SyncState::Applied),
        "statuses: {:?}",
        report.statuses
    );
    let stream = TcpStream::connect(("127.0.0.1", listen_port)).await;
    assert!(
        stream.is_ok(),
        "listener bound despite unresolvable hostname target"
    );
}

#[test]
fn runtime_wal_compact_failure_rolls_back() {
    let dir = temp_dir("wal-compact-fail");
    let path = dir.join("traffic.wal");
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    wal.append_batch(
        "node-1",
        vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 10, 1)],
        1,
    )
    .unwrap();
    wal.append_batch(
        "node-1",
        vec![wal_item(RULE_B, i32::from(LegRole::Ingress), 20, 1)],
        1,
    )
    .unwrap();
    // Block the rewrite temp path with a directory: rewrite must fail
    // and memory/disk/reopen must all still agree on the original batches.
    let tmp = dir.join("traffic.wal.tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    assert!(wal.compact(601).is_err());
    let pending = wal.pending();
    assert_eq!(pending.len(), 2);
    assert_eq!(
        pending.iter().map(|r| r.seq_id).collect::<Vec<_>>(),
        vec![1, 2]
    );
    drop(wal);
    std::fs::remove_dir_all(&tmp).unwrap();
    let reopened = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(reopened.pending().len(), 2);
    let outcome = reopened.compact(601).unwrap();
    assert_eq!(outcome.packed_slots, 1);
    assert_eq!(reopened.pending_count(), 1);
    assert_eq!(reopened.pending(), pending);
    assert_eq!(reopened.next_seq_id(), 3);
    assert_eq!(
        reopened
            .pending()
            .into_iter()
            .flat_map(|r| r.items)
            .map(|i| i.raw_in)
            .sum::<u64>(),
        30
    );
}

#[test]
fn runtime_wal_append_recovers_after_full_rejection() {
    let dir = temp_dir("wal-recover");
    let path = dir.join("traffic.wal");
    let config = WalConfig {
        max_pending_batches: 1,
        ..WalConfig::default()
    };
    let wal = TrafficWal::open(&path, config).unwrap();
    wal.append_batch(
        "node-1",
        vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 10, 100)],
        100,
    )
    .unwrap();
    assert!(
        wal.append_batch(
            "node-1",
            vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 99, 200)],
            200
        )
        .is_err()
    );
    assert!(
        wal.ack(&TrafficBatchAck {
            seq_id: 1,
            accepted_items: 1,
            ..Default::default()
        })
        .unwrap()
    );
    let third = wal
        .append_batch(
            "node-1",
            vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 30, 300)],
            300,
        )
        .unwrap();
    assert_eq!(third.seq_id, 2);
    drop(wal);
    let reopened = TrafficWal::open(&path, WalConfig::default()).unwrap();
    let pending = reopened.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].items[0].raw_in, 30);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_resend_compact_concurrent_no_double_count() {
    let dir = temp_dir("runtime-resend-compact");
    let harness = test_runtime(dir);
    let now = now_unix();
    harness
        .runtime
        .wal()
        .append_batch(
            "node-1",
            vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 10, 1)],
            1,
        )
        .unwrap();
    harness
        .runtime
        .wal()
        .append_batch(
            "node-1",
            vec![wal_item(RULE_A, i32::from(LegRole::Ingress), 20, 1)],
            1,
        )
        .unwrap();
    harness.link.set_connected(true, now);
    let runtime = &harness.runtime;
    let (resent, compacted) = tokio::join!(runtime.resend_pending(), runtime.compact_wal(1000));
    resent.unwrap();
    compacted.unwrap();
    // Dedupe by seq across sink reports and pending WAL state.
    let mut by_seq: HashMap<u64, u64> = HashMap::new();
    let mut record = |report: &relvo_proto::v1::TrafficBatchReport| {
        let total: u64 = report.items.iter().map(|i| i.raw_in).sum();
        if let Some(existing) = by_seq.get(&report.seq_id) {
            assert_eq!(
                *existing, total,
                "seq {} reported inconsistently",
                report.seq_id
            );
        } else {
            by_seq.insert(report.seq_id, total);
        }
    };
    for env in harness.sink.lock().unwrap().iter() {
        if let Some(Payload::TrafficBatchReport(report)) = &env.payload {
            record(report);
        }
    }
    for report in harness.runtime.wal().pending() {
        record(&report);
    }
    let total: u64 = by_seq.values().sum();
    assert_eq!(
        total, 30,
        "each byte reportable under exactly one seq: {by_seq:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_replay_after_restart_checks_the_listener_before_reporting_success() {
    let dir = temp_dir("restart-before-bind");
    let (signing, verifying) = panel();
    let config = RuntimeConfig::new(Uuid::parse_str(LOCAL).unwrap(), verifying, dir.clone());
    let busy = tokio::net::TcpListener::bind(("0.0.0.0", 0)).await.unwrap();
    let port = busy.local_addr().unwrap().port();
    let mut full = full_with_epoch("epoch-1", 1, vec![direct_rule(port, 8080, 1)]);
    sign_full(&mut full, &signing);
    let store = SnapshotStore::with_persist_path(
        verifying,
        VerifyOptions::default(),
        dir.join("snapshot.wal"),
    );
    let applied = store.apply_full(&full, now_unix()).unwrap();
    store.persist(&applied.persist).unwrap();
    drop(store);

    let mut harness = test_runtime_with_config(signing, config);
    for _ in 0..2 {
        let report = harness
            .runtime
            .apply_full_snapshot(&full, now_unix())
            .await
            .unwrap();
        assert!(!report.changed);
        assert_eq!(report.statuses.len(), 1);
        assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
        assert_eq!(report.statuses[0].actual_listen_port, 0);
        let error = report.statuses[0].error.as_ref().unwrap();
        assert_eq!(error.params["io_kind"], "AddrInUse");
    }
    drop(busy);
    let recovered = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert!(!recovered.changed);
    assert_eq!(recovered.statuses.len(), 1);
    let status = &recovered.statuses[0];
    assert_eq!(status.sync_state, i32::from(SyncState::Applied));
    assert_eq!(status.actual_listen_port, u32::from(port));
    assert!(status.error.is_none());
    TcpStream::connect(("127.0.0.1", port)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_replay_reuses_applied_statuses() {
    let dir = temp_dir("runtime-replay");
    let mut harness = test_runtime(dir);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut full = full_with_epoch("epoch-1", 1, vec![direct_rule(listen_port, echo_port, 1)]);
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    let replay = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert!(!replay.changed);
    assert_eq!(
        replay.statuses.len(),
        1,
        "replay reports the installed listener"
    );
    assert_eq!(replay.statuses[0].sync_state, i32::from(SyncState::Applied));
    assert_eq!(
        replay.statuses[0].actual_listen_port,
        u32::from(listen_port)
    );
    // Store-level: full-at-current-version after a delta with identical
    // content is idempotent, not a hash-kind conflict.
    let (key, verifying) = panel();
    let store = SnapshotStore::new(verifying, VerifyOptions::default());
    let mut f1 = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut f1, &key);
    store.apply_full(&f1, now_unix()).unwrap();
    let mut d = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![delta_op_upsert(minimal_rule(RULE_A, 2))],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut d, &key);
    store.apply_delta(&d, now_unix()).unwrap();
    let mut f2 = full_with_epoch("epoch-1", 2, vec![minimal_rule(RULE_A, 2)]);
    sign_full(&mut f2, &key);
    let again = store.apply_full(&f2, now_unix()).unwrap();
    assert!(
        !again.changed,
        "same-content full after delta is idempotent"
    );
}

#[test]
fn runtime_linkstate_offline_from_disconnect() {
    let link = LinkState::new();
    assert_eq!(link.offline_secs(1000), None);
    link.set_connected(true, 100);
    link.set_connected(false, 200);
    assert_eq!(
        link.offline_secs(260),
        Some(60),
        "measured from disconnect, not connect"
    );
    link.set_connected(true, 300);
    assert_eq!(link.offline_secs(400), None, "cleared on reconnect");
    assert_eq!(link.last_connected_unix(), 300);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_dns_policy_preserved_and_unknown_rejected() {
    let dir = temp_dir("runtime-dnspolicy");
    let mut harness = test_runtime(dir);
    let mut rule = direct_rule(free_port().await, 9, 1);
    rule.targets[0].dns_policy = i32::from(DnsPolicy::Unspecified);
    let mut full = full_with_epoch("epoch-1", 1, vec![rule.clone()]);
    sign_full(&mut full, &harness.signing);
    let report = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Applied));
    let decision = harness
        .runtime
        .route_decision(Uuid::parse_str(RULE_A).unwrap())
        .unwrap();
    assert_eq!(decision.target.unwrap().dns_policy, DnsPolicy::Unspecified);
    // Unknown dns_policy value fails the rule at compile time.
    let mut bad = rule;
    bad.version = 2;
    bad.protocol = i32::from(Protocol::Tcp);
    bad.listen_addr = "127.0.0.1".to_owned();
    bad.listen_port_start = 1;
    bad.listen_port_end = 1;
    bad.port_map_mode = i32::from(PortMapMode::PortToPort);
    bad.targets[0].dns_policy = 99;
    let mut full2 = full_with_epoch("epoch-1", 2, vec![bad]);
    sign_full(&mut full2, &harness.signing);
    let report = harness
        .runtime
        .apply_full_snapshot(&full2, now_unix())
        .await
        .unwrap();
    assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
    let msg = report.statuses[0]
        .error
        .as_ref()
        .map(|e| e.message.clone())
        .unwrap_or_default();
    assert!(
        msg.contains("dns_policy"),
        "unknown dns_policy rejected loudly: {msg}"
    );
}

#[test]
fn runtime_sampler_diag_first_single_owner() {
    use relvo_agent::diag::DiagState;
    let diag = Arc::new(DiagState::new());
    let registry = Arc::new(RuleMetricsRegistry::new());
    let diag_clone = diag.clone();
    let registry_clone = registry.clone();
    let resolver: Arc<dyn Fn(Uuid) -> Arc<RuleMetrics> + Send + Sync> =
        Arc::new(move |id| match diag_clone.metrics_for(id) {
            Ok(arc) => registry_clone.register(id, &arc),
            Err(_) => registry_clone.metrics_for(id),
        });
    let sampler =
        TrafficSampler::with_resolver(Uuid::parse_str(LOCAL).unwrap(), registry, resolver);
    let rule_id = Uuid::parse_str(RULE_A).unwrap();
    // Diag serving counts into the DiagState arc before any runtime touch.
    diag.metrics_for(rule_id).unwrap().diag_bytes.add(9);
    let items = sampler.sample_rules(
        &[(rule_id, "user-1".to_owned(), i32::from(LegRole::Ingress))],
        3700,
    );
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].diag_bytes, 9,
        "diag bytes drained from the single-owner arc"
    );
}

#[test]
fn runtime_snapshot_corrupt_final_frame_truncated() {
    let dir = temp_dir("snapshot-final-frame");
    let (key, verifying) = panel();
    let path = dir.join("snapshot.wal");
    let store = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &key);
    let outcome = store.apply_full(&full, now_unix()).unwrap();
    store.persist(&outcome.persist).unwrap();
    // Zero-filled complete final frame (torn sector): startup proceeds.
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(&20_u32.to_be_bytes()).unwrap();
        file.write_all(&[0_u8; 36]).unwrap();
    }
    let reopened = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path);
    let loaded = reopened
        .load_persisted()
        .unwrap()
        .expect("final corrupt frame truncated, state survives");
    assert_eq!(loaded.config_version, 1);
}

// ---------- Tunnel handoff, reconciliation, and replay ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_tunnel_listener_handoff_contract() {
    use relvo_core::ListenerConfig;
    use relvo_transport::raw::RawTransportModule;
    let dir = temp_dir("runtime-listener-handoff");
    let (signing, verifying) = panel();
    let sink: Arc<Mutex<Vec<ControlEnvelope>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = sink.clone();
    let sink_fn: Arc<dyn Fn(ControlEnvelope) + Send + Sync> =
        Arc::new(move |env| captured.lock().unwrap().push(env));
    let link = Arc::new(LinkState::new());
    let listen_port = free_port().await;
    let mut config = RuntimeConfig::new(Uuid::parse_str(LOCAL).unwrap(), verifying, dir);
    config.tunnel_listens = vec![ListenerConfig {
        scheme: "raw".to_owned(),
        listen_addr: SocketAddr::from(([127, 0, 0, 1], listen_port)),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    }];
    let mut runtime = AgentRuntime::new(
        config,
        Arc::new(TransportRegistry::new()),
        Arc::new(DnsResolver::new().unwrap()),
        Arc::new(PipePool::new(16, 65_536)),
        sink_fn,
        link,
    )
    .unwrap();
    let echo_port = spawn_echo_server().await;
    let mut full = full_with_epoch(
        "epoch-1",
        1,
        vec![direct_rule(free_port().await, echo_port, 1)],
    );
    sign_full(&mut full, &signing);
    runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let builds_in_factory = builds.clone();
    let factory: relvo_agent::runtime::TunnelFactory = Arc::new(move || {
        builds_in_factory.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut registry = TransportRegistry::new();
        registry.register(Arc::new(RawTransportModule));
        DnsResolver::new().ok().map(|dns| (registry, dns))
    });
    runtime
        .install_tunnel_server_with_factory(factory)
        .expect("installs");
    let old_listeners = runtime.listen_tunnel().await.unwrap();
    assert_eq!(old_listeners.len(), 1);
    let mut full2 = full_with_epoch("epoch-1", 2, vec![]);
    sign_full(&mut full2, &signing);
    let report = runtime
        .apply_full_snapshot(&full2, now_unix())
        .await
        .unwrap();
    assert!(report.tunnel_rotated);
    assert!(
        runtime.listen_tunnel().await.is_err(),
        "old listener still bound: drop before re-listen"
    );
    drop(old_listeners);
    let new_listeners = runtime.listen_tunnel().await.unwrap();
    assert_eq!(
        new_listeners.len(),
        1,
        "re-listen on rotated server succeeds after drop"
    );
    assert!(builds.load(std::sync::atomic::Ordering::SeqCst) >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_tunnel_stale_persists_in_later_reports() {
    let dir = temp_dir("runtime-stale-persist");
    let mut harness = test_runtime(dir);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut full = full_with_epoch("epoch-1", 1, vec![direct_rule(listen_port, echo_port, 1)]);
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    harness
        .runtime
        .install_tunnel_server(TransportRegistry::new(), DnsResolver::new().unwrap());
    let mut full2 = full_with_epoch("epoch-1", 2, vec![]);
    sign_full(&mut full2, &harness.signing);
    let report2 = harness
        .runtime
        .apply_full_snapshot(&full2, now_unix())
        .await
        .unwrap();
    assert!(report2.tunnel_stale);
    let mut full3 = full_with_epoch("epoch-1", 3, vec![]);
    sign_full(&mut full3, &harness.signing);
    let report3 = harness
        .runtime
        .apply_full_snapshot(&full3, now_unix())
        .await
        .unwrap();
    assert!(
        report3.tunnel_stale,
        "stale flag persists in later reports when nothing installed"
    );
    assert!(harness.runtime.tunnel_stale());
}

#[test]
fn runtime_persist_cross_epoch_stale_skipped_and_seeded() {
    let dir = temp_dir("persist-cross-epoch");
    let (key, verifying) = panel();
    let path = dir.join("snapshot.wal");
    let store = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &key);
    let out1 = store.apply_full(&full, now_unix()).unwrap();
    store.persist(&out1.persist).unwrap();
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![delta_op_upsert(minimal_rule(RULE_A, 2))],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &key);
    let out2 = store.apply_delta(&delta, now_unix()).unwrap();
    store.persist(&out2.persist).unwrap();
    let mut full_e2 = full_with_epoch("epoch-2", 1, vec![minimal_rule(RULE_B, 1)]);
    sign_full(&mut full_e2, &key);
    let out3 = store.apply_full(&full_e2, now_unix()).unwrap();
    store.persist(&out3.persist).unwrap();
    store.persist(&out1.persist).unwrap();
    store.persist(&out2.persist).unwrap();
    let reopened =
        SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path.clone());
    let loaded = reopened.load_persisted().unwrap().expect("epoch-2 state");
    assert_eq!(loaded.cluster_epoch, "epoch-2");
    let len_before = std::fs::metadata(&path).unwrap().len();
    reopened.persist(&out2.persist).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), len_before);
    let again = SnapshotStore::with_persist_path(verifying, VerifyOptions::default(), path);
    assert_eq!(
        again.load_persisted().unwrap().unwrap().cluster_epoch,
        "epoch-2"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_deleted_rule_accrual_during_reconcile_drained() {
    let dir = temp_dir("runtime-accrual-window");
    let mut harness = test_runtime(dir);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut full = full_with_epoch("epoch-1", 1, vec![direct_rule(listen_port, echo_port, 1)]);
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    let rule_id = Uuid::parse_str(RULE_A).unwrap();
    harness.runtime.metrics_for(rule_id).raw_in.add(10);
    let registry = harness.runtime.registry().clone();
    harness.runtime.set_reconcile_hook(Some(Arc::new(move || {
        registry.metrics_for(rule_id).raw_in.add(55);
    })));
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![RuleDeltaOp {
            op: Some(Op::DeleteRule(RULE_A.to_owned())),
        }],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &harness.signing);
    harness
        .runtime
        .apply_delta_batch(&delta, now_unix())
        .await
        .unwrap();
    let total: u64 = harness
        .runtime
        .wal()
        .pending()
        .iter()
        .flat_map(|r| r.items.iter())
        .map(|i| i.raw_in)
        .sum();
    assert_eq!(
        total, 65,
        "pre-drain 10 + during-reconcile accrual 55 both captured"
    );
    assert!(harness.runtime.registry().get(rule_id).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_replay_replays_failed_status() {
    let dir = temp_dir("runtime-replay-failed");
    let mut harness = test_runtime(dir);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port().await;
    let mut bad = direct_rule(free_port().await, echo_port, 1);
    bad.rule_id = RULE_B.to_owned();
    bad.targets[0].dns_policy = 99;
    let mut full = full_with_epoch(
        "epoch-1",
        1,
        vec![direct_rule(listen_port, echo_port, 1), bad],
    );
    sign_full(&mut full, &harness.signing);
    let first = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert_eq!(first.statuses.len(), 2);
    let bad_first = first
        .statuses
        .iter()
        .find(|s| s.rule_id == RULE_B)
        .expect("bad status");
    assert_eq!(bad_first.sync_state, i32::from(SyncState::Failed));
    let replay = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert!(!replay.changed);
    let bad_replay = replay
        .statuses
        .iter()
        .find(|s| s.rule_id == RULE_B)
        .expect("bad replay status");
    assert_eq!(
        bad_replay.sync_state,
        i32::from(SyncState::Failed),
        "replay must not claim Applied for originally-failed rule"
    );
    assert_eq!(bad_replay.error, bad_first.error);
    let good_replay = replay
        .statuses
        .iter()
        .find(|s| s.rule_id == RULE_A)
        .expect("good replay");
    assert_eq!(good_replay.sync_state, i32::from(SyncState::Applied));
    assert_eq!(good_replay.actual_listen_port, u32::from(listen_port));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_compile_fails_closed_on_unsupported_params() {
    async fn status_for(mutate: impl Fn(&mut RuleSpec)) -> (i32, String) {
        let (mut harness, _peer) = udp_metrics::tls_pair().await;
        let mut rule = direct_rule(free_port().await, 9, 1);
        mutate(&mut rule);
        if !rule.hops.is_empty() {
            rule.tunnel_assignment = Some(relvo_proto::v1::TunnelAssignment {
                recipient_node_id: LOCAL.into(),
                role: relvo_proto::v1::TunnelRole::Ingress.into(),
                ..Default::default()
            });
        }
        let mut full = full_with_epoch("epoch-1", 1, vec![rule]);
        if !full.rules[0].hops.is_empty() {
            local_stage(&mut full.rules[0]);
            full.required_extensions
                .push(relvo_proto::stage::CAPABILITY.into());
            full.required_extensions
                .push(relvo_proto::SIGNED_TUNNEL_ROLE_CAPABILITY.into());
        }
        sign_full(&mut full, &harness.signing);
        let report = harness
            .runtime
            .apply_full_snapshot(&full, now_unix())
            .await
            .unwrap();
        let status = &report.statuses[0];
        (
            status.sync_state,
            status
                .error
                .as_ref()
                .map_or_else(String::new, |e| e.message.clone()),
        )
    }

    let (state, message) = status_for(|rule| {
        rule.guard = Some(GuardPolicy {
            sni_whitelist: vec!["*.example.com".to_owned()],
            ..Default::default()
        });
    })
    .await;
    assert_eq!(state, i32::from(SyncState::Failed), "sni: {message}");
    assert!(message.contains("SNI"), "sni message: {message}");

    let (state, message) = status_for(|rule| {
        let second = rule.targets[0].clone();
        rule.targets.push(second);
    })
    .await;
    assert_eq!(state, i32::from(SyncState::Failed), "multi: {message}");
    assert!(message.contains("multiple"), "multi message: {message}");

    let (state, message) = status_for(|rule| {
        rule.outbound_proxy_proto = relvo_proto::v1::OutboundProxyProto::V2.into();
        rule.hops = vec![HopSpec {
            hop_index: 0,
            node_id: NODE_X.into(),
            scheme: "tls".to_owned(),
            endpoint: "127.0.0.1:9".to_owned(),
            ..Default::default()
        }];
    })
    .await;
    // Tunnel-rule outbound PP compiles: the egress node applies it
    // from its local egress policy with per-connection metadata.
    assert_eq!(state, i32::from(SyncState::Applied), "tunnel PP: {message}");

    // Direct outbound PP and a plumbed peek timeout compile cleanly.
    let (state, message) = status_for(|rule| {
        rule.outbound_proxy_proto = relvo_proto::v1::OutboundProxyProto::V2.into();
        rule.guard = Some(GuardPolicy {
            peek_timeout_ms: 750,
            ..Default::default()
        });
        rule.udp_idle_timeout_secs = 45;
    })
    .await;
    assert_eq!(state, i32::from(SyncState::Applied), "direct PP: {message}");

    // A relay's outgoing hop cannot present a grant. Check the signed
    // assignment before the runtime could attempt to install a listener.
    let mut rule = direct_rule(free_port().await, 9, 1);
    rule.tunnel_assignment = Some(relvo_proto::v1::TunnelAssignment {
        recipient_node_id: LOCAL.into(),
        role: relvo_proto::v1::TunnelRole::Relay.into(),
        hop_index: Some(0),
        predecessor_node_ids: vec![NODE_X.into()],
    });
    rule.hops = [LOCAL, NODE_Y]
        .into_iter()
        .enumerate()
        .map(|(i, node)| HopSpec {
            hop_index: u32::try_from(i).unwrap(),
            node_id: node.into(),
            scheme: "tls".into(),
            endpoint: "127.0.0.1:9".into(),
            ..Default::default()
        })
        .collect();
    local_stage(&mut rule);
    assert!(relvo_proto::validate_tunnel_assignment(&rule, LOCAL).is_ok());
    rule.hops[1].grant_id = Some(Uuid::from_u128(1234).to_string());
    rule.hops[1].proof = Some(vec![9; 64]);
    assert!(relvo_proto::validate_tunnel_assignment(&rule, LOCAL).is_err());
}
/// A signed delta touching only rule B must leave rule A's listener
/// bound. An existing connection must still echo after the update.
/// Single-rule updates must also keep p95 latency below 50 ms over
/// 20 measured applications.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_signed_delta_keeps_unchanged_listener_and_p95() {
    let dir = temp_dir("runtime-delta-incremental");
    let mut harness = test_runtime(dir);
    let echo_port = spawn_echo_server().await;
    let port_a = free_port().await;
    let port_b = free_port().await;
    let rule_b = |version: u64| {
        let mut rule = direct_rule(port_b, echo_port, version);
        rule.rule_id = RULE_B.to_owned();
        rule
    };
    let mut full = full_with_epoch(
        "epoch-1",
        1,
        vec![direct_rule(port_a, echo_port, 1), rule_b(1)],
    );
    sign_full(&mut full, &harness.signing);
    let report = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert!(report.changed);
    assert_eq!(report.statuses.len(), 2);
    assert!(
        report
            .statuses
            .iter()
            .all(|s| s.sync_state == i32::from(SyncState::Applied)),
        "both rules applied: {:?}",
        report.statuses
    );

    // Held-open connection through rule A: survives only if A's
    // listener (and its session generation) is not rebound.
    let mut held = TcpStream::connect(("127.0.0.1", port_a)).await.unwrap();
    held.write_all(b"held-a").await.unwrap();
    let mut buf = [0_u8; 6];
    held.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"held-a");

    let rule_b_id = Uuid::parse_str(RULE_B).unwrap();
    let mut durations: Vec<Duration> = Vec::new();
    let mut config_version: u64 = 1;
    for i in 0..22 {
        config_version += 1;
        let mut delta = SignedDeltaBatch {
            cluster_epoch: "epoch-1".to_owned(),
            base_version: config_version - 1,
            target_version: config_version,
            ops: vec![delta_op_upsert(rule_b(config_version))],
            issued_at_unix: now_unix(),
            ..Default::default()
        };
        sign_delta(&mut delta, &harness.signing);
        let started = std::time::Instant::now();
        let applied = harness
            .runtime
            .apply_delta_batch(&delta, now_unix())
            .await
            .unwrap();
        durations.push(started.elapsed());
        assert!(applied.changed, "delta {i} changed");
        assert_eq!(
            applied.touched_rule_ids,
            [rule_b_id].into_iter().collect(),
            "delta {i} touched only rule B"
        );
        if i == 0 {
            held.write_all(b"still-a").await.unwrap();
            let mut buf = [0_u8; 7];
            tokio::time::timeout(Duration::from_secs(5), held.read_exact(&mut buf))
                .await
                .expect("held connection still echoes after delta")
                .unwrap();
            assert_eq!(&buf, b"still-a", "rule A listener not rebound by B delta");
        }
    }
    drop(held);

    // 20 measured applies after 2 warmups; p95 of the sample.
    let mut measured: Vec<Duration> = durations.into_iter().skip(2).collect();
    assert_eq!(measured.len(), 20);
    measured.sort();
    let median = measured[measured.len() / 2];
    let p95 = measured[(measured.len() * 95).div_ceil(100) - 1];
    let max = *measured.last().unwrap();
    eprintln!(
        "signed-delta incremental timings: median={median:?} p95={p95:?} max={max:?} all={measured:?}"
    );
    assert!(
        p95 < Duration::from_millis(50),
        "p95 {p95:?} must be < 50ms"
    );

    assert_eq!(echo_roundtrip(port_a, b"fresh-a").await, b"fresh-a");
    assert_eq!(echo_roundtrip(port_b, b"fresh-b").await, b"fresh-b");
    harness.runtime.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn tunnel_without_signed_role_cannot_infer_a_receiver_or_install_ingress() {
    for scheme in ["raw", "tls", "wss"] {
        let mut harness = test_runtime(temp_dir("no-role"));
        let mut rule = direct_rule(free_port().await, 9, 1);
        rule.hops.push(HopSpec {
            node_id: NODE_X.into(),
            scheme: scheme.into(),
            endpoint: "x.invalid:443".into(),
            ..Default::default()
        });
        let mut full = full_with_epoch("epoch-1", 1, vec![rule]);
        full.egress_policies.push(EgressRulePolicy {
            rule_id: RULE_A.into(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            version: 1,
            ..Default::default()
        });
        sign_full(&mut full, &harness.signing);
        let report = harness
            .runtime
            .apply_full_snapshot(&full, now_unix())
            .await
            .unwrap();
        assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
        let policy = harness.runtime.tunnel_policy_for(&report.generation);
        assert_eq!(policy.relay_entry_count(), 0);
        assert_eq!(policy.egress_entry_count(), 0);
        harness.runtime.shutdown_and_flush().await.unwrap();
    }
}

#[test]
fn routes_fingerprint_covers_hop_grant() {
    use relvo_agent::runtime::compile::routes_fingerprint;
    use relvo_core::ResolvedHop;
    use relvo_core::types::HopGrant;

    fn routes(grant: Option<HopGrant>) -> HashMap<Uuid, Vec<ResolvedHop>> {
        HashMap::from([(
            Uuid::from_u128(1),
            vec![ResolvedHop {
                hop_index: 0,
                node_id: Uuid::nil(),
                scheme: "raw".to_owned(),
                endpoint: "127.0.0.1:9".to_owned(),
                via_endpoint: None,
                server_name: None,
                pinned_spki_sha256: None,
                tunnel_credential: None,
                grant,
                pro_extensions: HashMap::new(),
            }],
        )])
    }
    let grant = |proof: Vec<u8>| {
        Some(HopGrant {
            grant_id: Uuid::from_u128(1234),
            proof,
        })
    };
    let base = routes_fingerprint(&routes(grant(vec![1u8; 16])));
    assert_eq!(base, routes_fingerprint(&routes(grant(vec![1u8; 16]))));
    assert_ne!(
        base,
        routes_fingerprint(&routes(grant(vec![2u8; 16]))),
        "proof-only change must change the fingerprint"
    );
    assert_ne!(
        base,
        routes_fingerprint(&routes(None)),
        "grant removal must change the fingerprint"
    );
    assert_ne!(
        base,
        routes_fingerprint(&routes(Some(HopGrant {
            grant_id: Uuid::from_u128(1235),
            proof: vec![1u8; 16],
        }))),
        "grant-id-only change must change the fingerprint"
    );
}
