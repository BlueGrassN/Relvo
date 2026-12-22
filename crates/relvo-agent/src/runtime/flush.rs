//! Traffic flush / WAL resend / quota-hint / metrics tick impl block
//! for [`super::AgentRuntime`] (split from `runtime.rs` for line caps).

use std::io;
use std::sync::atomic::Ordering;
use std::time::Instant;

use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{NodeMetrics, QuotaBudgetHint, QuotaBudgetState, TrafficBatchAck};

use super::{
    AgentRuntime, FlushOutcome, MANAGER_SHUTDOWN_TIMEOUT, QuotaHintOutcome, RuntimeError, now_unix,
};
use crate::snapshot::Snapshot;
use crate::telemetry::sampler::Drains;

pub(super) mod cadence;
pub(super) mod delivery;

#[derive(Clone, Copy)]
enum Drain {
    Full { hint: bool },
    Selected,
}

impl AgentRuntime {
    fn cadence(&self) -> std::sync::MutexGuard<'_, cadence::Cadence> {
        self.reporting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn full_threshold(&self) -> u64 {
        self.config
            .early_flush_bytes
            .saturating_sub(self.cadence().sampled)
    }

    /// The configured reporting deadline is unconditional, including for
    /// low-volume nodes and while disconnected. No empty batch is written.
    pub async fn flush_periodic_traffic(&self, now: i64) -> Result<FlushOutcome, RuntimeError> {
        self.flush_traffic(now, true).await
    }

    /// Preserve the normal full-sample thresholds. Between these, only
    /// eligible rules explicitly confirmed by the panel can drain early.
    /// Quiet probes do not touch the WAL file or send control messages.
    pub async fn check_early_traffic(&self, now: i64) -> Result<FlushOutcome, RuntimeError> {
        let threshold = if self.early_flush_pending() {
            1
        } else {
            self.full_threshold()
        };
        if self.sampler.early_bytes_ready(threshold) {
            return self.flush_traffic(now, false).await;
        }
        let deferred = FlushOutcome {
            deferred: true,
            ..FlushOutcome::default()
        };
        let _guard = self.flush_lock.lock().await;
        if !self.link.is_connected() || !self.wal.pending_ids(1)?.is_empty() {
            return Ok(deferred);
        }
        let Some((rules, threshold)) = self.cadence().probe(Instant::now()) else {
            return Ok(deferred);
        };
        let Some(snapshot) = self.store.current() else {
            return Ok(deferred);
        };
        let items = self
            .sampler
            .sample_selected(&snapshot, &rules, threshold, now);
        if items.is_empty() {
            return Ok(deferred);
        }
        self.append_traffic(items.into(), now, Drain::Selected)
    }

    /// Drain the current snapshot. Forced drains always append; explicit
    /// early samples below threshold retain their original drain time and
    /// ownership until a later append, never returning to live counters.
    pub async fn flush_traffic(&self, now: i64, force: bool) -> Result<FlushOutcome, RuntimeError> {
        let Some(snapshot) = self.store.current() else {
            return Ok(FlushOutcome::default());
        };
        self.flush_snapshot(&snapshot, now, force).await
    }

    /// Draining before a generation swap and on a tick must have identical
    /// durability/identity semantics, including retry of a deleted rule.
    pub(super) async fn drain_outgoing(
        &mut self,
        outgoing: &crate::snapshot::Snapshot,
        now: i64,
    ) -> Result<(), RuntimeError> {
        self.flush_snapshot(outgoing, now, true)
            .await
            .map(|_| ())
            .inspect_err(|_| self.retry_snapshot = true)
    }

    pub(super) async fn finish_rotation(&self, old: &Snapshot, next: &Snapshot, now: i64) {
        *self.cadence() = cadence::Cadence::default();
        self.sampler
            .retire_changed(&self.diag_state, old, next, true);
        let live = next
            .rules
            .keys()
            .chain(next.egress.keys())
            .copied()
            .collect();
        self.registry.evict_except(&live);
        // Both superseded and freshly compiled writers may have recorded
        // bytes during the swap. Retry a failed append under its original
        // identity using the same path as a failed periodic sample.
        if let Err(error) = self.flush_snapshot(next, now, true).await {
            tracing::error!(%error, "post-reconcile traffic drain failed");
        }
    }

    /// Stop admission and wait for in-flight handlers before the final WAL
    /// append. On a deadline overrun persist the available bytes anyway and
    /// tell the supervisor that this was not a clean shutdown.
    pub async fn shutdown_and_flush(&mut self) -> Result<(), RuntimeError> {
        self.tunnel_lifetime.shutdown();
        self.tunnel_server = None;
        self.manager_epoch = None;
        self.rule_cache = super::compile::RuleCache::new();
        let manager = self.manager.take();
        let close = async {
            if let Some(manager) = manager {
                manager.shutdown().await;
            }
            // The supervisor has already stopped accept loops. All metered
            // handlers hold a permit until exit. Idle reverse sockets use
            // their own budget and are cancelled by shutdown above.
            let limit = u32::try_from(self.config.tunnel_max_connections.max(1))
                .map_err(io::Error::other)?;
            let _idle = self
                .tunnel_lifetime
                .slots
                .acquire_many(limit)
                .await
                .map_err(io::Error::other)?;
            Ok::<_, io::Error>(())
        };
        let stopped = tokio::time::timeout(MANAGER_SHUTDOWN_TIMEOUT, close)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "forwarding shutdown timed out",
                ))
            });
        if let Err(error) = &stopped {
            tracing::error!(%error, "forwarding shutdown incomplete, draining available traffic");
        }
        let traffic = self.flush_traffic(now_unix(), true).await;
        let snapshot = self.persistence.drain(&self.store).await;
        traffic?;
        snapshot?;
        stopped.map_err(RuntimeError::Engine)
    }

    async fn flush_snapshot(
        &self,
        snapshot: &crate::snapshot::Snapshot,
        now: i64,
        force: bool,
    ) -> Result<FlushOutcome, RuntimeError> {
        let _guard = self.flush_lock.lock().await;
        let samples = self.sampler.sample_drains(snapshot, now);
        if samples.items.is_empty() {
            if force {
                self.cadence().sampled = 0;
            }
            return Ok(FlushOutcome::default());
        }
        // Consume the current hint, not another hint arriving during fsync.
        // A failed append restores it; an empty sample never consumes it.
        let early = self.early_flush.swap(false, Ordering::AcqRel);
        if !force
            && !early
            && crate::telemetry::sample_bytes(samples.items.iter()) < self.full_threshold()
        {
            self.sampler.retain_uncommitted(samples);
            return Ok(FlushOutcome {
                deferred: true,
                ..FlushOutcome::default()
            });
        }
        self.append_traffic(samples, now, Drain::Full { hint: early })
    }

    fn append_traffic(
        &self,
        mut samples: Drains,
        now: i64,
        drain: Drain,
    ) -> Result<FlushOutcome, RuntimeError> {
        let (seq_id, durable) = match self.wal.append_drains(
            &self.config.node_id.to_string(),
            &samples.items,
            &samples.cuts,
            now,
        ) {
            Ok(appended) => appended,
            Err(error) => {
                self.sampler.retain_uncommitted(samples);
                if matches!(drain, Drain::Full { hint: true }) {
                    self.early_flush.store(true, Ordering::Release);
                }
                return Err(RuntimeError::Wal(error));
            }
        };
        if durable < samples.items.len() {
            samples.discard_prefix(durable);
            self.sampler.retain_uncommitted(samples);
            if matches!(drain, Drain::Full { hint: true }) {
                self.early_flush.store(true, Ordering::Release);
            }
            self.pump_traffic()?;
            return Err(RuntimeError::Wal(crate::wal::WalError::Full(
                "partial append, uncommitted suffix retained for retry",
            )));
        }
        // After append the WAL alone owns these bytes, even on mark/send
        // failure. Mark before handoff so compaction cannot change a sequence
        // that Panel may already have applied; only a complete ACK retires it.
        {
            let mut cadence = self.cadence();
            cadence.sampled = match drain {
                Drain::Selected => cadence
                    .sampled
                    .saturating_add(crate::telemetry::sample_bytes(samples.items.iter())),
                Drain::Full { .. } => 0,
            };
        }
        let sent = self.pump_traffic()?.contains(&seq_id);
        if sent {
            self.cadence().sent(seq_id, Instant::now());
        }
        Ok(FlushOutcome {
            report_seq_id: Some(seq_id),
            sent,
            deferred: false,
        })
    }

    /// Panel ACK: confirmed batches leave the WAL (see `TrafficWal::ack`
    /// for partial-ACK retention).
    pub fn on_traffic_ack(&self, ack: &TrafficBatchAck) -> Result<bool, RuntimeError> {
        let complete = self.wal.ack(ack)?;
        if complete {
            self.cadence().acknowledge(ack, Instant::now());
        }
        Ok(complete)
    }

    /// Compact WAL batches unconfirmed >10 min (un-sent only; see WAL
    /// docs). Returns the compaction outcome.
    pub async fn compact_wal(
        &self,
        now: i64,
    ) -> Result<crate::wal::CompactionOutcome, RuntimeError> {
        let _guard = self.flush_lock.lock().await;
        Ok(self.wal.compact(now)?)
    }

    /// Collect system metrics and, when connected, emit payload 24.
    #[must_use]
    pub fn collect_metrics(&self, now: i64) -> NodeMetrics {
        let (tcp, udp) = self.registry.active_counts();
        let mut sample =
            self.system
                .collect_with_sessions(&self.config.node_id.to_string(), tcp, udp, now);
        if let Some(snapshot) = self.store.current() {
            sample.config_version = snapshot.config_version;
            sample.rule_rates = self.rates.collect(&snapshot.rules, &self.registry);
        }
        sample
    }

    pub fn send_metrics(&self, now: i64) -> NodeMetrics {
        let metrics = self.collect_metrics(now);
        if self.link.is_connected() {
            (self.sink)(Self::envelope(Payload::NodeMetrics(metrics.clone())));
        }
        metrics
    }

    /// Versioned hints only trigger an early flush. The panel owns suspension.
    pub fn on_quota_hint(&self, hint: &QuotaBudgetHint) -> QuotaHintOutcome {
        let state = hint.budget_state;
        if hint.version == 0
            || hint.issued_at_unix <= 0
            || hint.budget_state() == QuotaBudgetState::Unspecified
        {
            return QuotaHintOutcome {
                accepted: false,
                budget_state: state,
            };
        }
        let mut hints = match self.quota_hints.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some((current_version, _)) = hints.get(&hint.user_id)
            && hint.version <= *current_version
        {
            return QuotaHintOutcome {
                accepted: false,
                budget_state: state,
            };
        }
        hints.insert(hint.user_id.clone(), (hint.version, state));
        drop(hints);
        if state != i32::from(QuotaBudgetState::Ok) {
            self.early_flush.store(true, Ordering::Relaxed);
        }
        QuotaHintOutcome {
            accepted: true,
            budget_state: state,
        }
    }

    #[must_use]
    pub fn early_flush_pending(&self) -> bool {
        self.early_flush.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn offline_secs(&self, now: i64) -> Option<u64> {
        self.link.offline_secs(now)
    }

    /// True when `max_offline_secs = Some(cap)` is configured and
    /// the link has been down longer than the cap. Canonical
    /// semantics: `None` = indefinite forwarding (+ cert-expiry
    /// grace, supervisor-translated) and is NEVER exceeded here.
    /// The runtime does not auto-stop forwarding (snapshot keeps
    /// serving); the supervisor enforces via forced flush per
    /// tick (see [`Self::flush_if_cap_exceeded`]) — listeners are
    /// deliberately not torn down.
    #[must_use]
    pub fn max_offline_exceeded(&self, now: i64) -> bool {
        let Some(cap) = self.config.max_offline_secs else {
            return false;
        };
        self.link.offline_secs(now).is_some_and(|secs| secs > cap)
    }

    /// Supervisor enforcement for [`Self::max_offline_exceeded`]:
    /// force-flush traffic into the WAL (sent iff connected —
    /// when exceeded the link is down, so batches stay pending
    /// for `resend_pending` on reconnect) and report `true` so
    /// the supervisor can warn once per transition. Returns
    /// `false` when no cap is configured or not yet exceeded.
    pub async fn flush_if_cap_exceeded(&self, now: i64) -> Result<bool, RuntimeError> {
        if !self.max_offline_exceeded(now) {
            return Ok(false);
        }
        self.flush_traffic(now, true).await?;
        Ok(true)
    }
}
