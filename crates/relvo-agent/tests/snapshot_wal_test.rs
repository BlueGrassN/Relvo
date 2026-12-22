//! Signed snapshot log continuity and bounded frame recovery.
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

use relvo_agent::snapshot::canonical::{delta_snapshot_hash, full_snapshot_hash};
use relvo_agent::snapshot::{
    PersistRequest, SnapshotApplyError, SnapshotStore, SnapshotStoreError, VerifyOptions,
};
use relvo_crypto::ed25519::{SigningKey, generate_keypair, sign};
use relvo_proto::Message as _;
use relvo_proto::v1::{
    EgressRulePolicy, FullSnapshot, RuleDeltaOp, RuleSpec, SignedDeltaBatch, rule_delta_op::Op,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;
const EPOCH: &str = "wal-test-epoch";
const MIB: usize = 1024 * 1024;

struct Fixture {
    root: PathBuf,
    key: SigningKey,
    rule: Uuid,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("snapshot-wal-test-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        Self {
            root,
            key: generate_keypair().unwrap(),
            rule: Uuid::new_v4(),
        }
    }

    fn path(&self) -> PathBuf {
        self.root.join("snapshot.wal")
    }

    fn store(&self) -> SnapshotStore {
        SnapshotStore::with_persist_path(
            self.key.verifying_key(),
            VerifyOptions::default(),
            self.path(),
        )
    }

    fn rule(&self, version: u64, bytes: usize) -> RuleSpec {
        RuleSpec {
            rule_id: self.rule.to_string(),
            version,
            user_id: "x".repeat(bytes),
            ..Default::default()
        }
    }

    fn full(&self, store: &SnapshotStore, version: u64) -> PersistRequest {
        let mut full = FullSnapshot {
            cluster_epoch: EPOCH.to_owned(),
            config_version: version,
            issued_at_unix: NOW,
            rules: vec![self.rule(version, 1)],
            ..Default::default()
        };
        full.snapshot_hash = full_snapshot_hash(&full).to_vec();
        full.panel_signature = sign(&self.key, &full.snapshot_hash).to_vec();
        store.apply_full(&full, NOW).unwrap().persist
    }

    fn signed_delta(&self, version: u64, ops: Vec<RuleDeltaOp>) -> SignedDeltaBatch {
        let mut delta = SignedDeltaBatch {
            cluster_epoch: EPOCH.to_owned(),
            base_version: version - 1,
            target_version: version,
            ops,
            issued_at_unix: NOW,
            ..Default::default()
        };
        delta.snapshot_hash = delta_snapshot_hash(&delta).to_vec();
        delta.panel_signature = sign(&self.key, &delta.snapshot_hash).to_vec();
        delta
    }

    fn delta(&self, store: &SnapshotStore, version: u64, bytes: usize) -> PersistRequest {
        let delta = self.signed_delta(
            version,
            vec![RuleDeltaOp {
                op: Some(Op::Rule(self.rule(version, bytes))),
            }],
        );
        store.apply_delta(&delta, NOW).unwrap().persist
    }

    fn chain(&self) -> (Vec<u8>, Vec<u8>) {
        let store = self.store();
        store.persist(&self.full(&store, 1)).unwrap();
        store.persist(&self.delta(&store, 2, 10)).unwrap();
        let prefix = fs::read(self.path()).unwrap();
        store.persist(&self.delta(&store, 3, 10)).unwrap();
        let mut complete = fs::read(self.path()).unwrap();
        let tail = complete.split_off(prefix.len());
        assert_eq!(prefix, complete);
        (prefix, tail)
    }

    fn expect_version(&self, store: &SnapshotStore, version: u64) {
        let snapshot = store.load_persisted().unwrap().unwrap();
        assert_eq!(snapshot.config_version, version);
        assert_eq!(snapshot.rules[&self.rule].version, version);
    }

    fn reject_unchanged(&self, corrupt: &[u8]) {
        fs::write(self.path(), corrupt).unwrap();
        let reopened = self.store();
        assert!(reopened.load_persisted().is_err());
        assert!(reopened.current().is_none());
        assert_eq!(fs::read(self.path()).unwrap(), corrupt);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn replay_distinguishes_rule_and_egress_deletion_for_the_same_id() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, 1)).unwrap();
    let policy = EgressRulePolicy {
        rule_id: f.rule.to_string(),
        version: 2,
        ..Default::default()
    };
    for (version, op) in [
        (2, Op::EgressPolicy(policy)),
        (3, Op::DeleteRule(f.rule.to_string())),
        (4, Op::DeleteEgress(f.rule.to_string())),
    ] {
        let batch = f.signed_delta(version, vec![RuleDeltaOp { op: Some(op) }]);
        let applied = store.apply_delta(&batch, NOW).unwrap();
        store.persist(&applied.persist).unwrap();
        let recovered = f.store().load_persisted().unwrap().unwrap();
        assert_eq!(recovered.config_version, version);
        assert_eq!(
            recovered.snapshot_hash,
            store.current().unwrap().snapshot_hash
        );
        assert_eq!(recovered.rules.contains_key(&f.rule), version < 3);
        assert_eq!(recovered.egress.contains_key(&f.rule), version < 4);
    }
}

#[test]
fn missing_operation_or_invalid_delete_id_rejects_the_whole_batch() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, 1)).unwrap();
    for op in [
        None,
        Some(Op::DeleteRule(String::new())),
        Some(Op::DeleteEgress("invalid".into())),
    ] {
        let missing = op.is_none();
        let batch = f.signed_delta(
            2,
            vec![
                RuleDeltaOp {
                    op: Some(Op::DeleteRule(f.rule.to_string())),
                },
                RuleDeltaOp { op },
            ],
        );
        let Err(SnapshotStoreError::Apply(error)) = store.apply_delta(&batch, NOW) else {
            panic!("invalid delta was not rejected during application");
        };
        if missing {
            assert!(matches!(error, SnapshotApplyError::MissingOperation));
        } else {
            assert!(matches!(error, SnapshotApplyError::InvalidRuleId { .. }));
        }
        let current = store.current().unwrap();
        assert_eq!(current.config_version, 1);
        assert!(current.rules.contains_key(&f.rule));
    }
}

#[test]
fn log_larger_than_one_frame_limit_keeps_every_delta_until_signed_replacement() {
    let fixture = Fixture::new();
    let store = fixture.store();
    let initial = fixture.full(&store, 0);
    store.persist(&initial).unwrap();
    // The live state only has one rule. Its history legitimately exceeds
    // the per-frame limit and cannot be compacted by dropping old deltas.
    for version in 1..=33 {
        let update = fixture.delta(&store, version, 2 * MIB);
        store.persist(&update).unwrap();
    }
    let len = fs::metadata(fixture.path()).unwrap().len();
    assert!(len > 64 * 1024 * 1024);
    let reopened = fixture.store();
    fixture.expect_version(&reopened, 33);
    let tail = reopened.current().unwrap();
    assert_eq!(tail.snapshot_hash, store.current().unwrap().snapshot_hash);
    assert_eq!(tail.rules[&fixture.rule].user_id.len(), 2 * MIB);
    reopened.persist(&initial).unwrap();
    assert_eq!(fs::metadata(fixture.path()).unwrap().len(), len);

    let replacement = fixture.full(&reopened, 34);
    reopened.persist(&replacement).unwrap();
    assert!(fs::metadata(fixture.path()).unwrap().len() < 1024);
    let compacted = fixture.store();
    fixture.expect_version(&compacted, 34);
    compacted
        .persist(&fixture.delta(&compacted, 35, 10))
        .unwrap();
    fixture.expect_version(&fixture.store(), 35);
}

#[test]
fn repair_only_incomplete_suffix_then_append_and_restart() {
    let f = Fixture::new();
    let (prefix, tail) = f.chain();
    for n in [1, 3, 4, 5, tail.len() / 2, tail.len() - 16, tail.len() - 1] {
        fs::write(f.path(), &prefix).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(f.path())
            .unwrap()
            .write_all(&tail[..n])
            .unwrap();
        let reopened = f.store();
        f.expect_version(&reopened, 2);
        assert_eq!(fs::read(f.path()).unwrap(), prefix);
        reopened.persist(&f.delta(&reopened, 3, 10)).unwrap();
        f.expect_version(&f.store(), 3);
    }
}

#[test]
fn complete_frame_damage_and_invalid_lengths_never_erase_the_verified_prefix() {
    let f = Fixture::new();
    let (prefix, tail) = f.chain();
    for offset in [
        8,
        prefix.len() - 1,
        prefix.len() + 7,
        prefix.len() + tail.len() - 1,
    ] {
        let mut bad = [prefix.as_slice(), tail.as_slice()].concat();
        bad[offset] ^= 1;
        f.reject_unchanged(&bad);
    }
    let actual = u32::from_be_bytes(tail[..4].try_into().unwrap());
    for len in [0, u32::MAX, 64 * 1024 * 1024 + 1, actual - 1, actual + 1] {
        let mut bad = [prefix.as_slice(), tail.as_slice()].concat();
        bad[prefix.len()..prefix.len() + 4].copy_from_slice(&len.to_be_bytes());
        f.reject_unchanged(&bad);
    }
    // A corrupted interior length may extend past the end of the log.
    // A valid subsequent frame must survive that error too.
    let mut bad = [prefix.as_slice(), tail.as_slice()].concat();
    let first = u32::from_be_bytes(prefix[..4].try_into().unwrap());
    let next = 4 + usize::try_from(first).unwrap() + 16;
    let oversized = u32::try_from(bad.len()).unwrap();
    bad[next..next + 4].copy_from_slice(&oversized.to_be_bytes());
    f.reject_unchanged(&bad);
    f.reject_unchanged(&prefix[..7]);
}

#[test]
fn signed_verification_failure_precedes_any_torn_tail_repair() {
    let f = Fixture::new();
    let (prefix, mut tail) = f.chain();
    // Recompute the local checksum over a modified wire message. A valid
    // frame checksum alone must never authorize the persisted update.
    let checksum = tail.len() - 16;
    let mut delta = SignedDeltaBatch::decode(&tail[5..checksum]).unwrap();
    delta.panel_signature[0] ^= 1;
    tail[5..checksum].copy_from_slice(&delta.encode_to_vec());
    let digest = Sha256::digest(&tail[4..checksum]);
    tail[checksum..].copy_from_slice(&digest[..16]);
    let damaged = [prefix.as_slice(), tail.as_slice(), &[0, 0, 0]].concat();
    f.reject_unchanged(&damaged);
}

#[test]
fn out_of_order_append_is_retryable_without_poisoning_recovery() {
    let f = Fixture::new();
    let store = f.store();
    let first = f.full(&store, 1);
    let second = f.delta(&store, 2, 12);
    let third = f.delta(&store, 3, 18);
    assert!(matches!(
        store.persist(&second),
        Err(SnapshotStoreError::Apply(
            SnapshotApplyError::NeedFullSnapshot
        ))
    ));
    assert!(!f.path().exists());
    store.persist(&first).unwrap();
    assert!(matches!(
        store.persist(&third),
        Err(SnapshotStoreError::Apply(
            SnapshotApplyError::VersionGap { .. }
        ))
    ));
    f.expect_version(&f.store(), 1);
    store.persist(&second).unwrap();
    store.persist(&third).unwrap();
    f.expect_version(&f.store(), 3);
}

#[test]
fn oversized_update_is_rejected_before_a_new_generation_becomes_visible() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, 1)).unwrap();
    let too_large = FullSnapshot {
        cluster_epoch: EPOCH.to_owned(),
        config_version: 2,
        rules: vec![f.rule(2, 64 * MIB)],
        ..Default::default()
    };
    assert!(matches!(
        store.apply_full(&too_large, NOW),
        Err(SnapshotStoreError::CorruptPersisted(_))
    ));
    assert_eq!(store.current().unwrap().config_version, 1);
    assert!(store.persist(&PersistRequest::Full(too_large)).is_err());
    f.expect_version(&f.store(), 1);
}

#[path = "snapshot/recovery.rs"]
mod recovery;

#[test]
fn review_same_version_full_should_repair_failed_persist() {
    let f = Fixture::new();
    let s = f.store();
    s.persist(&f.full(&s, 1)).unwrap();
    let second = f.delta(&s, 2, 1);
    let tmp = f.root.join("moved");
    fs::rename(f.path(), &tmp).unwrap();
    let failed = s.persist(&second);
    fs::rename(tmp, f.path()).unwrap();
    assert!(failed.is_err());
    assert!(s.persist(&f.delta(&s, 3, 1)).is_err());
    s.persist(&f.full(&s, 3)).unwrap();
    f.expect_version(&f.store(), 3);
}

#[test]
fn review_full_replay_after_delta_should_match_fresh_panel_hash() {
    let f = Fixture::new();
    let s = f.store();
    s.persist(&f.full(&s, 1)).unwrap();
    s.persist(&f.delta(&s, 2, 1)).unwrap();
    let fresh = f.store();
    let _ = f.full(&fresh, 2);
    let checkpoint = f.full(&s, 2);
    s.persist(&checkpoint).unwrap();
    let replayed = s.current().unwrap();
    let same = fresh.current().unwrap();
    assert_eq!(replayed.rules, same.rules);
    assert_eq!(replayed.snapshot_hash, same.snapshot_hash);
    assert_eq!(
        f.store().load_persisted().unwrap().unwrap().snapshot_hash,
        same.snapshot_hash
    );
}

#[test]
fn reaudit_same_full_after_losing_durable_file_restores_signed_base() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, 1)).unwrap();
    fs::remove_file(f.path()).unwrap();
    store.persist(&f.full(&store, 1)).unwrap();
    let loaded = f.store().load_persisted().unwrap();
    assert_eq!(loaded.map(|s| s.config_version), Some(1));
}

#[test]
fn reaudit_active_epoch_switches_back_without_accepting_an_undurable_view() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, 1)).unwrap();
    let mut full = FullSnapshot {
        cluster_epoch: "secondary".into(),
        config_version: 1,
        issued_at_unix: NOW,
        rules: vec![f.rule(1, 1)],
        ..Default::default()
    };
    full.snapshot_hash = full_snapshot_hash(&full).to_vec();
    full.panel_signature = sign(&f.key, &full.snapshot_hash).to_vec();
    store
        .persist(&store.apply_full(&full, NOW).unwrap().persist)
        .unwrap();
    full.cluster_epoch = EPOCH.to_owned();
    full.config_version = 2;
    full.rules[0].version = 2;
    full.snapshot_hash = full_snapshot_hash(&full).to_vec();
    full.panel_signature = sign(&f.key, &full.snapshot_hash).to_vec();
    assert!(matches!(
        store.apply_full(&full, NOW),
        Err(SnapshotStoreError::Apply(SnapshotApplyError::RetiredEpoch))
    ));
    let live = store.current().unwrap();
    let loaded = f.store().load_persisted().unwrap().unwrap();
    assert_eq!(live.cluster_epoch, "secondary");
    assert_eq!(loaded.cluster_epoch, live.cluster_epoch);
    assert_eq!(loaded.config_version, live.config_version);
}

#[test]
fn signed_node_wide_delta_restamps_only_versions_and_replays_to_the_exact_checkpoint() {
    let f = Fixture::new();
    let store = f.store();
    let other = Uuid::new_v4();
    let full_at = |version, bytes| {
        let mut full = FullSnapshot {
            cluster_epoch: EPOCH.to_owned(),
            config_version: version,
            issued_at_unix: NOW,
            rules: vec![
                f.rule(version, bytes),
                RuleSpec {
                    rule_id: other.to_string(),
                    ..f.rule(version, 64)
                },
            ],
            egress_policies: vec![EgressRulePolicy {
                rule_id: other.to_string(),
                version,
                ..Default::default()
            }],
            ..Default::default()
        };
        full.snapshot_hash = full_snapshot_hash(&full).to_vec();
        full.panel_signature = sign(&f.key, &full.snapshot_hash).to_vec();
        full
    };
    store
        .persist(&store.apply_full(&full_at(1, 1), NOW).unwrap().persist)
        .unwrap();
    let mut delta = f.signed_delta(
        2,
        vec![RuleDeltaOp {
            op: Some(Op::Rule(f.rule(2, 2))),
        }],
    );
    delta.advance_row_versions = true;
    assert!(matches!(
        store.apply_delta(&delta, NOW),
        Err(SnapshotStoreError::Verify(_))
    ));
    assert_eq!(store.current().unwrap().config_version, 1);
    delta.snapshot_hash = delta_snapshot_hash(&delta).to_vec();
    delta.panel_signature = sign(&f.key, &delta.snapshot_hash).to_vec();
    store
        .persist(&store.apply_delta(&delta, NOW).unwrap().persist)
        .unwrap();
    let reopened = f.store();
    let replay = reopened.load_persisted().unwrap().unwrap();
    assert_eq!(replay.snapshot_hash.as_slice(), delta.snapshot_hash);
    assert_eq!(replay.rules[&other].version, 2);
    assert_eq!(replay.egress[&other].version, 2);
    assert_eq!(replay.rules[&other].user_id, "x".repeat(64));
    assert_eq!(replay.rules[&f.rule].user_id, "xx");
    let full = full_at(2, 2);
    let identical = reopened.apply_full(&full, NOW).unwrap();
    assert!(!identical.changed);
    assert_eq!(
        identical.generation.snapshot_hash.as_slice(),
        full.snapshot_hash
    );
}

#[test]
fn stamped_delta_rejects_wrong_upsert_versions_and_nonuniform_baselines_atomically() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, 1)).unwrap();
    let signed = |version, op| {
        let mut d = f.signed_delta(version, vec![RuleDeltaOp { op: Some(op) }]);
        d.advance_row_versions = true;
        d.snapshot_hash = delta_snapshot_hash(&d).to_vec();
        d.panel_signature = sign(&f.key, &d.snapshot_hash).to_vec();
        d
    };
    let reject = |d| {
        let old = store.current().unwrap();
        assert!(matches!(
            store.apply_delta(&d, NOW),
            Err(SnapshotStoreError::Apply(
                SnapshotApplyError::InconsistentRowVersion
            ))
        ));
        assert!(std::sync::Arc::ptr_eq(&old, &store.current().unwrap()));
    };
    reject(signed(2, Op::Rule(f.rule(3, 2))));
    let egress = EgressRulePolicy {
        rule_id: f.rule.to_string(),
        version: 1,
        ..Default::default()
    };
    reject(signed(2, Op::EgressPolicy(egress.clone())));
    let mixed = f.signed_delta(
        2,
        vec![
            RuleDeltaOp {
                op: Some(Op::Rule(f.rule(2, 2))),
            },
            RuleDeltaOp {
                op: Some(Op::EgressPolicy(egress)),
            },
        ],
    );
    store.apply_delta(&mixed, NOW).unwrap();
    reject(signed(3, Op::Rule(f.rule(3, 3))));
}

#[test]
fn maximal_base_cannot_claim_an_incremental_step_to_itself() {
    let f = Fixture::new();
    let store = f.store();
    store.persist(&f.full(&store, u64::MAX)).unwrap();
    let mut batch = f.signed_delta(u64::MAX, vec![]);
    batch.base_version = u64::MAX;
    batch.snapshot_hash = delta_snapshot_hash(&batch).to_vec();
    batch.panel_signature = sign(&f.key, &batch.snapshot_hash).to_vec();
    assert!(matches!(
        store.apply_delta(&batch, NOW),
        Err(SnapshotStoreError::Apply(
            SnapshotApplyError::NonIncrementalTarget { .. }
        ))
    ));
}
