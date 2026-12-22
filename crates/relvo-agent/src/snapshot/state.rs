//! Immutable snapshot generations and pure state transitions.
//!
//! A [`Snapshot`] generation is deeply immutable once built: the store
//! swaps `Arc<Snapshot>` generations atomically and in-flight consumers
//! keep their borrowed generation alive (clone the `Arc`, never hold a
//! lock). Transitions build fresh maps and swap only on whole-message
//! success, so a rejected batch never partially applies.
//!
//! Monotonicity (documented inferences where the spec is silent):
//! - full snapshot, same epoch: version must be `>` current, or `==` with
//!   identical verified content (idempotent redelivery); `==` with
//!   different content or `<` current rejects;
//! - full snapshot, new epoch: accepted at any version (panel bumps the
//!   opaque epoch on backup-restore to force exactly this resync);
//! - delta: epoch must equal the current epoch (epoch change requires a
//!   full snapshot); `target_version` must equal `base_version + 1`;
//!   `base_version` must equal the current version (gap => reject);
//!   a replayed delta whose target is already superseded is an idempotent
//!   no-op; per-rule upserts must carry a strictly newer `version` than
//!   the stored rule with the same id.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use relvo_proto::v1::{
    EgressRulePolicy, FullSnapshot, LegRole, ResumeCheck, RuleSpec, SignedDeltaBatch,
    rule_delta_op::Op,
};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SnapshotApplyError {
    #[error("delta received before any full snapshot")]
    NeedFullSnapshot,
    #[error("cluster_epoch changed {current} -> {incoming}; full snapshot required")]
    EpochMismatch { current: String, incoming: String },
    #[error("snapshot belongs to a previously retired cluster epoch")]
    RetiredEpoch,
    #[error("config version gap: base {base} does not match current {current}")]
    VersionGap { base: u64, current: u64 },
    #[error("delta target {target} is not base {base} + 1")]
    NonIncrementalTarget { base: u64, target: u64 },
    #[error("stale config version {incoming} below current {current}")]
    StaleVersion { incoming: u64, current: u64 },
    #[error("config version {version} redelivered with a different snapshot hash")]
    ConflictingVersion { version: u64 },
    #[error("invalid rule id in {context}: {value}")]
    InvalidRuleId {
        context: &'static str,
        value: String,
    },
    #[error("duplicate rule id {0} in full snapshot")]
    DuplicateRuleId(Uuid),
    #[error("inconsistent row version in node-wide delta")]
    InconsistentRowVersion,
    #[error("missing delta operation")]
    MissingOperation,
    #[error("stale per-rule version for rule {rule_id}: {incoming} <= {current}")]
    StaleRuleVersion {
        rule_id: Uuid,
        incoming: u64,
        current: u64,
    },
}

/// One immutable generation of the enrolled rule/egress state.
///
/// Manual `Debug`: `RuleSpec`/`HopSpec` values contain tunnel credentials,
/// which must never reach logs; only identity/summary fields are shown.
pub struct Snapshot {
    pub cluster_epoch: String,
    pub config_version: u64,
    /// Last verified `snapshot_hash` (full hash after a full snapshot,
    /// delta hash after a delta). Echoed in `ResumeCheck`.
    pub snapshot_hash: [u8; 32],
    pub issued_at_unix: i64,
    pub rules: BTreeMap<Uuid, RuleSpec>,
    pub egress: BTreeMap<Uuid, EgressRulePolicy>,
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Snapshot")
            .field("cluster_epoch", &self.cluster_epoch)
            .field("config_version", &self.config_version)
            .field("snapshot_hash", &hex(&self.snapshot_hash))
            .field("issued_at_unix", &self.issued_at_unix)
            .field("rules", &self.rules.len())
            .field("egress", &self.egress.len())
            .finish()
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

impl Snapshot {
    /// `(cluster_epoch, config_version, snapshot_hash, crl_version)` for
    /// the reconnect `ResumeCheck` (panel answers `304 UpToDate` on match).
    #[must_use]
    pub fn resume_check(&self, crl_version: u64) -> ResumeCheck {
        ResumeCheck {
            cluster_epoch: self.cluster_epoch.clone(),
            config_version: self.config_version,
            snapshot_hash: self.snapshot_hash.to_vec(),
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            crl_version,
            refresh_crl: false,
        }
    }

    /// Direct traffic originates here. Tunnel roles come only from the local assignment.
    #[must_use]
    pub fn rule_leg_role(&self, rule_id: Uuid, local_node: Uuid) -> i32 {
        let Some(rule) = self.rules.get(&rule_id) else {
            return i32::from(LegRole::Unspecified);
        };
        if rule.tunnel_assignment.is_some() {
            return match relvo_proto::validate_tunnel_assignment(rule, &local_node.to_string()) {
                Ok(relvo_proto::v1::TunnelRole::Ingress) => i32::from(LegRole::Ingress),
                Ok(relvo_proto::v1::TunnelRole::Relay) => i32::from(LegRole::Relay),
                Ok(relvo_proto::v1::TunnelRole::Egress) => i32::from(LegRole::Egress),
                _ => i32::from(LegRole::Unspecified),
            };
        }
        if rule.hops.is_empty() {
            i32::from(LegRole::Ingress)
        } else {
            i32::from(LegRole::Unspecified)
        }
    }
}

/// Outcome of a pure transition. `changed` tracks configuration changes.
/// A signed replay can still replace the resume hash without a reconcile.
///
/// `touched` lists every rule/egress id the transition upserted or
/// deleted (for a changed full snapshot: the whole new id set; for
/// an idempotent replay: empty). Incremental consumers (runtime
/// delta reconcile) use it to distinguish touched rules from
/// carried-over ones.
#[derive(Clone)]
pub struct AppliedSnapshot {
    pub generation: Arc<Snapshot>,
    pub changed: bool,
    pub touched: BTreeSet<Uuid>,
}

fn parse_rule_id(value: &str, context: &'static str) -> Result<Uuid, SnapshotApplyError> {
    Uuid::parse_str(value).map_err(|_| SnapshotApplyError::InvalidRuleId {
        context,
        value: value.to_owned(),
    })
}

/// Build the generation for a verified full snapshot.
pub fn apply_full(
    current: Option<&Snapshot>,
    full: &FullSnapshot,
    verified_hash: [u8; 32],
) -> Result<AppliedSnapshot, SnapshotApplyError> {
    let mut rules = BTreeMap::new();
    for rule in &full.rules {
        let id = parse_rule_id(&rule.rule_id, "full.rules")?;
        if rules.insert(id, rule.clone()).is_some() {
            return Err(SnapshotApplyError::DuplicateRuleId(id));
        }
    }
    let mut egress = BTreeMap::new();
    for policy in &full.egress_policies {
        let id = parse_rule_id(&policy.rule_id, "full.egress_policies")?;
        if egress.insert(id, policy.clone()).is_some() {
            return Err(SnapshotApplyError::DuplicateRuleId(id));
        }
    }
    if let Some(current) = current
        && current.cluster_epoch == full.cluster_epoch
    {
        if full.config_version < current.config_version {
            return Err(SnapshotApplyError::StaleVersion {
                incoming: full.config_version,
                current: current.config_version,
            });
        }
        if full.config_version == current.config_version {
            // Idempotent when the verified hash matches OR the decoded
            // content equals current state (full-kind hash after a
            // delta-applied generation differs by domain, not content).
            if verified_hash == current.snapshot_hash
                || (rules == current.rules && egress == current.egress)
            {
                return Ok(AppliedSnapshot {
                    generation: Arc::new(Snapshot {
                        cluster_epoch: current.cluster_epoch.clone(),
                        config_version: current.config_version,
                        snapshot_hash: verified_hash,
                        issued_at_unix: full.issued_at_unix,
                        rules,
                        egress,
                    }),
                    changed: false,
                    touched: BTreeSet::new(),
                });
            }
            return Err(SnapshotApplyError::ConflictingVersion {
                version: full.config_version,
            });
        }
    }
    let touched: BTreeSet<Uuid> = rules.keys().chain(egress.keys()).copied().collect();
    Ok(AppliedSnapshot {
        generation: Arc::new(Snapshot {
            cluster_epoch: full.cluster_epoch.clone(),
            config_version: full.config_version,
            snapshot_hash: verified_hash,
            issued_at_unix: full.issued_at_unix,
            rules,
            egress,
        }),
        changed: true,
        touched,
    })
}

fn validate_delta_base(
    current: &Snapshot,
    batch: &SignedDeltaBatch,
) -> Result<(), SnapshotApplyError> {
    if batch.base_version != current.config_version {
        return Err(SnapshotApplyError::VersionGap {
            base: batch.base_version,
            current: current.config_version,
        });
    }
    if batch.advance_row_versions
        && (current
            .rules
            .values()
            .any(|r| r.version != batch.base_version)
            || current
                .egress
                .values()
                .any(|p| p.version != batch.base_version)
            || batch.ops.iter().any(|o| match &o.op {
                Some(Op::Rule(r)) => r.version != batch.target_version,
                Some(Op::EgressPolicy(p)) => p.version != batch.target_version,
                _ => false,
            }))
    {
        return Err(SnapshotApplyError::InconsistentRowVersion);
    }
    Ok(())
}

/// Build the generation for a verified delta batch applied to `current`.
pub fn apply_delta(
    current: &Snapshot,
    batch: &SignedDeltaBatch,
    verified_hash: [u8; 32],
) -> Result<AppliedSnapshot, SnapshotApplyError> {
    if batch.cluster_epoch != current.cluster_epoch {
        return Err(SnapshotApplyError::EpochMismatch {
            current: current.cluster_epoch.clone(),
            incoming: batch.cluster_epoch.clone(),
        });
    }
    if batch.base_version.checked_add(1) != Some(batch.target_version) {
        return Err(SnapshotApplyError::NonIncrementalTarget {
            base: batch.base_version,
            target: batch.target_version,
        });
    }
    if batch.target_version <= current.config_version {
        // Already applied or superseded: idempotent replay, ACK again.
        return Ok(AppliedSnapshot {
            generation: Arc::new(Snapshot {
                cluster_epoch: current.cluster_epoch.clone(),
                config_version: current.config_version,
                snapshot_hash: current.snapshot_hash,
                issued_at_unix: current.issued_at_unix,
                rules: current.rules.clone(),
                egress: current.egress.clone(),
            }),
            changed: false,
            touched: BTreeSet::new(),
        });
    }
    validate_delta_base(current, batch)?;
    let mut rules = current.rules.clone();
    let mut egress = current.egress.clone();
    let mut touched: BTreeSet<Uuid> = BTreeSet::new();
    for op in &batch.ops {
        match &op.op {
            Some(Op::Rule(rule)) => {
                let id = parse_rule_id(&rule.rule_id, "delta rule")?;
                if let Some(existing) = rules.get(&id)
                    && rule.version <= existing.version
                {
                    return Err(SnapshotApplyError::StaleRuleVersion {
                        rule_id: id,
                        incoming: rule.version,
                        current: existing.version,
                    });
                }
                rules.insert(id, rule.clone());
                touched.insert(id);
            }
            Some(Op::EgressPolicy(policy)) => {
                let id = parse_rule_id(&policy.rule_id, "delta egress")?;
                if let Some(existing) = egress.get(&id)
                    && policy.version <= existing.version
                {
                    return Err(SnapshotApplyError::StaleRuleVersion {
                        rule_id: id,
                        incoming: policy.version,
                        current: existing.version,
                    });
                }
                egress.insert(id, policy.clone());
                touched.insert(id);
            }
            Some(Op::DeleteRule(rule_id)) => {
                let id = parse_rule_id(rule_id, "delta delete rule")?;
                rules.remove(&id);
                touched.insert(id);
            }
            Some(Op::DeleteEgress(rule_id)) => {
                let id = parse_rule_id(rule_id, "delta delete egress")?;
                egress.remove(&id);
                touched.insert(id);
            }
            None => return Err(SnapshotApplyError::MissingOperation),
        }
    }
    // A delta and its same-version full checkpoint must agree byte for
    // byte, including version-only stamps on unrelated listeners. Do not
    // include those rows in the actual set of changed rules.
    if batch.advance_row_versions {
        for r in rules.values_mut() {
            r.version = batch.target_version;
        }
        for p in egress.values_mut() {
            p.version = batch.target_version;
        }
    }
    Ok(AppliedSnapshot {
        generation: Arc::new(Snapshot {
            cluster_epoch: current.cluster_epoch.clone(),
            config_version: batch.target_version,
            snapshot_hash: verified_hash,
            issued_at_unix: batch.issued_at_unix,
            rules,
            egress,
        }),
        changed: true,
        touched,
    })
}
