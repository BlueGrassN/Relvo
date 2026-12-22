//! Apply verified generations and finish post-publication accounting.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use relvo_proto::v1::{FullSnapshot, RouteNodeStatusReport, SignedDeltaBatch};
use uuid::Uuid;

use super::status::DeltaReports;
use super::{AgentRuntime, CompileStatus, RuleCompileOutcome, RuntimeError, Snapshot};

#[derive(Debug, Clone)]
pub struct RuntimeApplyReport {
    pub generation: Arc<Snapshot>,
    pub changed: bool,
    pub statuses: Vec<RouteNodeStatusReport>,
    pub persist_request: crate::snapshot::PersistRequest,
    /// Tunnel server rebuilt from the retained factory on this apply.
    /// Supervisor duty when true: drop old `TunnelListener`s/accept
    /// loops (the superseded admission stamp already denies new sessions),
    /// then `listen_tunnel()` on the rotated server and respawn loops.
    pub tunnel_rotated: bool,
    /// Installed tunnel server was superseded with no factory to
    /// rebuild from and has been uninstalled (loud stale state; the
    /// supervisor must reinstall via `install_tunnel_server*`).
    pub tunnel_stale: bool,
    /// Rule/egress ids this apply touched (full: the new
    /// generation's whole id set; delta: the batch's op ids —
    /// reported even on idempotent replay for observability).
    /// Mirrors `snapshot::AppliedSnapshot::touched` (the store's
    /// outcome type does not forward it, so delta derivation is
    /// repeated here from the verified batch ops).
    pub touched_rule_ids: BTreeSet<Uuid>,
}

/// Rule/egress ids touched by a verified delta batch (upsert
/// members + delete op ids). Mirrors
/// `snapshot::state::apply_delta`'s touched set; parse failures
/// cannot occur post-verification and are skipped.
pub(crate) fn delta_touched_ids(batch: &SignedDeltaBatch) -> BTreeSet<Uuid> {
    batch
        .ops
        .iter()
        .filter_map(|op| Uuid::parse_str(op.rule_id()?).ok())
        .collect()
}

/// The supervisor can queue actual listener outcomes before draining traffic
/// a second time. Retain the old generation through that drain. Never detach
/// the work or allow the next sync to race with the accounting handover.
#[must_use = "finish the publication before processing another generation"]
pub(crate) struct Publication {
    pub(crate) report: RuntimeApplyReport,
    /// Claimed by the supervisor only for a newly reconciled signed delta.
    /// Direct runtime callers still get the entire report in original order.
    pub(crate) delta: Option<DeltaReports>,
    outgoing: Option<Arc<Snapshot>>,
    now: i64,
}

impl Publication {
    pub(crate) async fn finish(mut self, runtime: &AgentRuntime) -> RuntimeApplyReport {
        if let Some(delta) = self.delta.take() {
            self.report.statuses = delta
                .rows
                .iter()
                .map(|row| delta.formatter.status(row))
                .collect();
        }
        if self.report.changed
            && let Some(old) = self.outgoing
        {
            runtime
                .finish_rotation(&old, &self.report.generation, self.now)
                .await;
        }
        runtime.persist_after_ack(&self.report);
        self.report
    }
}

impl AgentRuntime {
    /// Synchronous persist for callers outside a Tokio runtime (and for
    /// tests): serialized + sequence-guarded inside the store.
    pub fn persist_report_sync(&self, report: &RuntimeApplyReport) -> Result<(), RuntimeError> {
        Ok(self.store.persist(&report.persist_request)?)
    }

    /// Persist after the caller has sent the ACK statuses, using the
    /// exact verified wire message carried on the report. Idempotent:
    /// full rewrites replace the log; a delta frame appended twice
    /// replays as an idempotent no-op (target already superseded).
    /// `apply_*` already enqueues this automatically before returning;
    /// conn may call it again explicitly without harm.
    pub fn persist_after_ack(&self, report: &RuntimeApplyReport) {
        self.persistence
            .enqueue(&self.store, &report.persist_request);
    }

    /// Runs after publication and before the post-reconcile outgoing traffic drain.
    pub fn set_reconcile_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self
            .reconcile_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    pub(super) fn record_outcomes(&self, generation: &Snapshot, outcomes: &[RuleCompileOutcome]) {
        *self
            .last_outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((
            generation.cluster_epoch.clone(),
            generation.config_version,
            outcomes.to_vec(),
        ));
    }

    fn serving_reports(
        &self,
        generation: &Snapshot,
        now: i64,
    ) -> Option<Vec<RouteNodeStatusReport>> {
        let manager = self.manager.as_ref()?;
        let last = self
            .last_outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (epoch, version, outcomes) = last.as_ref()?;
        if *epoch != generation.cluster_epoch || *version != generation.config_version {
            return None;
        }
        for outcome in outcomes {
            if matches!(outcome.status, CompileStatus::Failed(_)) {
                return None;
            }
            if outcome.actual_listen_port != 0 {
                let spec = generation.rules.get(&outcome.rule_id)?;
                if !manager.serves(self.rule_cache.current(outcome.rule_id, spec)?) {
                    return None;
                }
            }
        }
        Some(self.status_reports(outcomes, now, None))
    }

    /// A persisted snapshot describes intent. Only an engine apply in
    /// this process can confirm that its listeners are actually serving.
    async fn reconcile_or_replay(
        &mut self,
        generation: &Snapshot,
        outgoing: Option<&Snapshot>,
        changed: bool,
        now: i64,
    ) -> Result<(Vec<RouteNodeStatusReport>, bool, bool), RuntimeError> {
        if !changed
            && self.manager_epoch.as_ref() == Some(&generation.cluster_epoch)
            && self
                .tunnel_lifetime
                .routes
                .as_ref()
                .is_some_and(|routes| routes.belongs_to(generation))
            && self
                .ingress_grant_deadline()
                .is_none_or(|deadline| deadline > now)
        {
            let statuses = if let Some(serving) = self.serving_reports(generation, now) {
                serving
            } else {
                // An occupied socket may be free now. Only this new attempt
                // can report success or a fresh AddrInUse for port selection.
                let (outcomes, conflicts) = self
                    .reconcile_listeners(generation, None, &HashSet::new())
                    .await;
                self.status_reports(&outcomes, now, Some(&conflicts))
            };
            return Ok((statuses, false, self.tunnel_stale.load(Ordering::Relaxed)));
        }
        self.probes.invalidate();
        let applied = self.reconcile_engine(generation, outgoing).await?;
        Ok((
            self.status_reports(&applied.outcomes, now, Some(&applied.bind_conflicts)),
            applied.tunnel_rotated,
            applied.tunnel_stale,
        ))
    }

    /// Bind/reconcile the persisted snapshot (startup path).
    pub async fn start(&mut self) -> Result<Vec<RuleCompileOutcome>, RuntimeError> {
        match self.store.current() {
            Some(generation) => Ok(self.reconcile_engine(&generation, None).await?.outcomes),
            None => Ok(Vec::new()),
        }
    }

    /// Verify + swap + reconcile a full snapshot; statuses are the ACK
    /// payloads conn sends back on payload 21 (memory-first, persist
    /// enqueued after reconcile for the async-after-ACK seam).
    ///
    /// Tunnel rotation duty: on a changed generation the installed
    /// tunnel server is rebuilt from the retained factory. When the
    /// report's `tunnel_rotated` is true the supervisor MUST drop old
    /// `TunnelListener`s/accept loops, then `listen_tunnel()` and respawn
    /// accept loops on the rotated server. When no factory pair can
    /// rebuild, the server is uninstalled as stale (`tunnel_stale` —
    /// supervisor must reinstall via `install_tunnel_server*` and
    /// re-listen). Idempotent replays reuse live placements and retry failed
    /// ones. Drain before the swap and again after reconcile.
    /// Still-live writers keep their original billing identity until the
    /// final sample even when the rule disappears or its owner changes.
    pub async fn apply_full_snapshot(
        &mut self,
        full: &FullSnapshot,
        now: i64,
    ) -> Result<RuntimeApplyReport, RuntimeError> {
        let publication = self.apply_full_reporting(full, now, |_| {}).await?;
        Ok(publication.finish(self).await)
    }

    pub(crate) async fn apply_full_reporting(
        &mut self,
        full: &FullSnapshot,
        now: i64,
        verified: impl FnOnce(&Snapshot),
    ) -> Result<Publication, RuntimeError> {
        let outgoing = self.store.current();
        if let Some(outgoing) = &outgoing {
            self.drain_outgoing(outgoing, now).await?;
        }
        let outcome = self.store.apply_full(full, now)?;
        let changed = outcome.changed;
        let generation = outcome.generation.clone();
        if changed {
            verified(&generation);
        }
        if !changed
            && outgoing
                .as_ref()
                .is_some_and(|old| old.snapshot_hash != generation.snapshot_hash)
        {
            self.probes.invalidate();
        }
        // Full snapshots report the whole new id set on change, none on replay.
        let touched_rule_ids: BTreeSet<Uuid> = if changed {
            generation
                .rules
                .keys()
                .chain(generation.egress.keys())
                .copied()
                .collect()
        } else {
            BTreeSet::new()
        };
        let (statuses, tunnel_rotated, tunnel_stale) = self
            .reconcile_or_replay(&generation, outgoing.as_deref(), changed, now)
            .await?;
        self.retry_snapshot = false;
        Ok(Publication {
            delta: None,
            outgoing,
            now,
            report: RuntimeApplyReport {
                generation,
                changed,
                statuses,
                persist_request: outcome.persist,
                tunnel_rotated,
                tunnel_stale,
                touched_rule_ids,
            },
        })
    }

    /// Verify + swap + reconcile a signed delta batch (see full).
    /// As for full views, untouched listeners retain their existing sessions.
    pub async fn apply_delta_batch(
        &mut self,
        batch: &SignedDeltaBatch,
        now: i64,
    ) -> Result<RuntimeApplyReport, RuntimeError> {
        let publication = self.apply_delta_reporting(batch, now, |_| {}).await?;
        Ok(publication.finish(self).await)
    }

    pub(crate) async fn apply_delta_reporting(
        &mut self,
        batch: &SignedDeltaBatch,
        now: i64,
        verified: impl FnOnce(&Snapshot),
    ) -> Result<Publication, RuntimeError> {
        let outgoing = self.store.current();
        if let Some(outgoing) = &outgoing {
            self.drain_outgoing(outgoing, now).await?;
        }
        let touched_rule_ids = delta_touched_ids(batch);
        let outcome = self.store.apply_delta(batch, now).inspect_err(|error| {
            if matches!(error, crate::snapshot::SnapshotStoreError::Apply(_)) {
                self.retry_snapshot = true;
            }
        })?;
        let changed = outcome.changed;
        let generation = outcome.generation.clone();
        if changed {
            verified(&generation);
        }
        let (statuses, delta, tunnel_rotated, tunnel_stale) = if changed {
            self.probes.invalidate();
            let applied = self
                .reconcile_engine(&generation, outgoing.as_deref())
                .await?;
            let delta = DeltaReports::new(
                self.config.node_id,
                now,
                applied.outcomes,
                applied.bind_conflicts,
            );
            (
                Vec::new(),
                Some(delta),
                applied.tunnel_rotated,
                applied.tunnel_stale,
            )
        } else {
            let (rows, rotated, stale) = self
                .reconcile_or_replay(&generation, outgoing.as_deref(), false, now)
                .await?;
            (rows, None, rotated, stale)
        };
        Ok(Publication {
            delta,
            outgoing,
            now,
            report: RuntimeApplyReport {
                generation,
                changed,
                statuses,
                persist_request: outcome.persist,
                tunnel_rotated,
                tunnel_stale,
                touched_rule_ids,
            },
        })
    }
}
