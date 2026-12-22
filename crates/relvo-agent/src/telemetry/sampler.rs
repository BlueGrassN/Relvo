//! Per-rule `RuleMetrics` registry + traffic sampler.
//!
//! This registry is the canonical per-rule metrics source: the engine
//! (`TcpConfig.metrics`), the diag layer (`DiagState::metrics_for`
//! arcs adopted via [`RuleMetricsRegistry::register`]), and this sampler
//! all drain/count the *same* `Arc<RuleMetrics>` per rule.
//!
//! Sampler contract (spec): only non-zero drained counters produce an
//! item, every item carries its `leg_role`, and `period_hour_unix` is
//! the accepted write time in Unix seconds for payload, and drain time
//! for untimed counters. Retrying an append never changes either value.

use std::sync::{Arc, Mutex};

use relvo_core::metrics::RuleMetrics;
use relvo_proto::v1::{LegRole, TrafficDeltaItem};
use uuid::Uuid;

use super::{buckets::merge_writers, sample_bytes};
use crate::diag::DiagState;
use crate::snapshot::Snapshot;

mod registry;
pub use registry::RuleMetricsRegistry;

/// Single-owner metrics resolver (e.g. diag-first in the runtime): the
/// sampler must create/resolve arcs through the same owner as engine
/// compile and diag serving, never a registry-local fork.
pub type MetricsResolver = Arc<dyn Fn(Uuid) -> Arc<RuleMetrics> + Send + Sync>;

/// Keep local drain boundaries until the WAL assigns sequence numbers.
/// Sample seconds within one drain belong to a single rounding window.
#[derive(Default)]
pub(crate) struct Drains {
    pub items: Vec<TrafficDeltaItem>,
    pub cuts: Vec<usize>,
}

impl From<Vec<TrafficDeltaItem>> for Drains {
    fn from(items: Vec<TrafficDeltaItem>) -> Self {
        Self {
            items,
            cuts: vec![],
        }
    }
}

impl Drains {
    fn append(&mut self, other: Self) {
        if self.items.is_empty() {
            *self = other;
        } else if !other.items.is_empty() {
            let base = self.items.len();
            self.cuts.push(base);
            self.cuts.extend(other.cuts.into_iter().map(|n| n + base));
            self.items.extend(other.items);
        }
    }

    pub fn discard_prefix(&mut self, n: usize) {
        self.items.drain(..n);
        self.cuts.retain_mut(|cut| {
            if *cut <= n {
                return false;
            }
            *cut -= n;
            true
        });
    }
}

#[derive(Clone)]
pub struct TrafficSampler {
    local_node: Uuid,
    registry: Arc<RuleMetricsRegistry>,
    resolver: Option<MetricsResolver>,
    /// Only already-drained, not-yet-appended observations belong here.
    /// Never put them back in the live, untimestamped core atomics.
    retained: Arc<Mutex<Drains>>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "registry/resolver handles summarized, not dumped"
)]
impl std::fmt::Debug for TrafficSampler {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrafficSampler")
            .field("local_node", &self.local_node)
            .field("has_resolver", &self.resolver.is_some())
            .finish()
    }
}

impl TrafficSampler {
    #[must_use]
    /// Resolver-less sampler: creates registry-local arcs. Unsafe for
    /// diag-attributed rules (diag serving counts into `DiagState` arcs
    /// this sampler would never drain) — production wiring must use
    /// `with_resolver` with the diag-first resolver.
    pub fn new(local_node: Uuid, registry: Arc<RuleMetricsRegistry>) -> Self {
        Self {
            local_node,
            registry,
            resolver: None,
            retained: Arc::default(),
        }
    }

    /// Sampler resolving arcs through a single-owner resolver (the
    /// runtime injects its diag-first resolver so first-touch creation
    /// can never fork counters away from engine/diag arcs).
    #[must_use]
    pub fn with_resolver(
        local_node: Uuid,
        registry: Arc<RuleMetricsRegistry>,
        resolver: MetricsResolver,
    ) -> Self {
        Self {
            local_node,
            registry,
            resolver: Some(resolver),
            retained: Arc::default(),
        }
    }

    fn metrics_arc(&self, rule_id: Uuid) -> Arc<RuleMetrics> {
        match &self.resolver {
            Some(resolver) => resolver(rule_id),
            None => self.registry.metrics_for(rule_id),
        }
    }

    #[must_use]
    pub fn registry(&self) -> &Arc<RuleMetricsRegistry> {
        &self.registry
    }

    fn source<'a>(&self, snapshot: &'a Snapshot, id: Uuid) -> Option<(&'a str, i32)> {
        if let Some(rule) = snapshot.rules.get(&id) {
            let role = snapshot.rule_leg_role(id, self.local_node);
            Some((&rule.user_id, role))
        } else {
            snapshot
                .egress
                .contains_key(&id)
                .then_some(("", i32::from(LegRole::Egress)))
        }
    }

    /// Install fresh counters before compiling a changed owner. For deletion
    /// let the final reconciliation finish before removing the lookup, since
    /// there is no replacement yet and callbacks can still resolve the old ID.
    pub(crate) fn retire_changed(
        &self,
        diag: &DiagState,
        old: &Snapshot,
        next: &Snapshot,
        removed: bool,
    ) {
        let ids = old
            .rules
            .keys()
            .chain(old.egress.keys().filter(|id| !old.rules.contains_key(id)));
        for &id in ids {
            let absent = !next.rules.contains_key(&id) && !next.egress.contains_key(&id);
            if absent != removed {
                continue;
            }
            if let Some((user, role)) = self.source(old, id)
                && (absent || self.source(next, id) != Some((user, role)))
            {
                self.registry.retire(diag, id, user, role);
            }
        }
    }

    /// Drain every snapshot rule (and egress policy) once. Rules sorted
    /// by id (`BTreeMap` order) for deterministic batches.
    #[must_use]
    pub fn sample_snapshot(&self, snapshot: &Snapshot, now_unix: i64) -> Vec<TrafficDeltaItem> {
        self.sample_drains(snapshot, now_unix).items
    }

    pub(crate) fn sample_drains(&self, snapshot: &Snapshot, now_unix: i64) -> Drains {
        let mut items = Vec::new();
        for (rule_id, spec) in &snapshot.rules {
            let leg_role = snapshot.rule_leg_role(*rule_id, self.local_node);
            items.extend(sample_one(
                &self.metrics_arc(*rule_id),
                *rule_id,
                &spec.user_id,
                leg_role,
                now_unix,
            ));
        }
        for rule_id in snapshot.egress.keys() {
            if snapshot.rules.contains_key(rule_id) {
                continue;
            }
            items.extend(sample_one(
                &self.metrics_arc(*rule_id),
                *rule_id,
                "",
                i32::from(LegRole::Egress),
                now_unix,
            ));
        }
        let live_len = items.len();
        self.registry.drain_retired(now_unix, &mut items);
        // A deleted rule may have been re-enrolled with the same identity.
        // Merge both observations into one item for that rule, role and sample time.
        if live_len != items.len() {
            items = merge_writers(items);
        }
        self.with_retained(items)
    }

    /// Probe only live, panel-selected ingress counters. Keep the other
    /// rules, retired writers and retry buckets on their original cadence:
    /// splitting a max-of-directions or rounded charge could change it.
    pub(crate) fn sample_selected(
        &self,
        snapshot: &Snapshot,
        ids: &[Uuid],
        threshold: u64,
        now: i64,
    ) -> Vec<TrafficDeltaItem> {
        if !self.registry.payload_ready(ids, threshold) {
            return Vec::new();
        }
        ids.iter()
            .filter_map(|&id| {
                let (user, role) = self.source(snapshot, id)?;
                if role != i32::from(LegRole::Ingress) {
                    return None;
                }
                let metrics = self.registry.get(id)?;
                Some(sample_one(&metrics, id, user, role, now))
            })
            .flatten()
            .collect()
    }

    /// Drain explicit `(rule_id, user_id, leg_role)` sources. Used by tests
    /// and by callers without a snapshot generation handy.
    #[must_use]
    pub fn sample_rules(
        &self,
        sources: &[(Uuid, String, i32)],
        now_unix: i64,
    ) -> Vec<TrafficDeltaItem> {
        let items = sources
            .iter()
            .flat_map(|(rule_id, user_id, leg_role)| {
                sample_one(
                    &self.metrics_arc(*rule_id),
                    *rule_id,
                    user_id,
                    *leg_role,
                    now_unix,
                )
            })
            .collect();
        self.with_retained(items).items
    }

    /// An in-between-ticks waterline check must not drain or rewrite counters.
    pub(crate) fn early_bytes_ready(&self, threshold: u64) -> bool {
        let held = sample_bytes(self.retained().items.iter());
        (held != 0 && held >= threshold)
            || self
                .registry
                .early_bytes_ready(threshold.saturating_sub(held))
    }

    fn retained(&self) -> std::sync::MutexGuard<'_, Drains> {
        self.retained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn with_retained(&self, fresh: Vec<TrafficDeltaItem>) -> Drains {
        let mut pending = std::mem::take(&mut *self.retained());
        pending.append(fresh.into());
        pending
    }

    /// Retain the original drain order and ownership until a durable append.
    pub fn recredit(&self, items: &[TrafficDeltaItem]) {
        self.retain_uncommitted(items.to_vec().into());
    }

    pub(crate) fn retain_uncommitted(&self, items: Drains) {
        self.retained().append(items);
    }
}

fn sample_one(
    metrics: &RuleMetrics,
    rule_id: Uuid,
    user_id: &str,
    leg_role: i32,
    now_unix: i64,
) -> Vec<TrafficDeltaItem> {
    metrics
        .drain_observations(now_unix)
        .into_iter()
        .filter(|(_, d)| d.raw_in | d.raw_out | d.wire_rx | d.wire_tx | d.diag_bytes != 0)
        .map(|(at, delta)| TrafficDeltaItem {
            rule_id: rule_id.to_string(),
            user_id: user_id.to_owned(),
            leg_role,
            raw_in: delta.raw_in,
            raw_out: delta.raw_out,
            wire_rx: delta.wire_rx,
            wire_tx: delta.wire_tx,
            diag_bytes: delta.diag_bytes,
            period_hour_unix: at,
        })
        .collect()
}

#[must_use]
pub fn floor_hour(unix_secs: i64) -> i64 {
    unix_secs.div_euclid(3600) * 3600
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_waterline_includes_both_legs_and_keeps_retained_bytes_once() {
        let registry = Arc::new(RuleMetricsRegistry::new());
        let id = Uuid::new_v4();
        let metrics = registry.metrics_for(id);
        let leg = i32::from(LegRole::Ingress);
        let sampler = TrafficSampler::new(Uuid::new_v4(), registry);
        let sources = [(id, "owner".to_owned(), leg)];

        metrics.add_forwarded(11);
        assert!(sampler.early_bytes_ready(22));
        assert!(!sampler.early_bytes_ready(23));
        assert_eq!(metrics.wire_totals(), (11, 11));
        let first = sampler.sample_rules(&sources, 3601);
        assert!(!sampler.early_bytes_ready(1));

        sampler.recredit(&first);
        metrics.wire_tx.add(4);
        metrics.add_forwarded(2);
        assert!(sampler.early_bytes_ready(30));
        assert!(!sampler.early_bytes_ready(31));
        let batch = sampler.sample_rules(&sources, 3602);
        assert_eq!(batch.len(), 2);
        assert_eq!((batch[0].wire_rx, batch[0].wire_tx), (11, 11));
        assert_eq!((batch[1].wire_rx, batch[1].wire_tx), (2, 6));
        assert!(!sampler.early_bytes_ready(1));
    }
}

#[cfg(test)]
mod observed_samples {
    use super::*;

    #[test]
    fn accepted_writes_keep_event_seconds_and_never_repeat_when_drained() {
        let registry = Arc::new(RuleMetricsRegistry::new());
        let id = Uuid::new_v4();
        let metrics = registry.metrics_for(id);
        let sampler = TrafficSampler::new(Uuid::new_v4(), registry);
        let sources = [(id, String::new(), i32::from(LegRole::Ingress))];
        metrics.record_payload_at(3599, 100, 0, 100);
        metrics.record_payload_at(3600, 0, 130, 130);
        metrics.record_payload_at(3600, 70, 0, 70);
        metrics.diag_bytes.add(4);
        let items = sampler.sample_rules(&sources, 5000);
        assert_eq!(
            items
                .iter()
                .map(|r| (
                    r.period_hour_unix,
                    r.raw_in,
                    r.raw_out,
                    r.wire_rx,
                    r.wire_tx,
                    r.diag_bytes
                ))
                .collect::<Vec<_>>(),
            [
                (3599, 100, 0, 100, 100, 0),
                (3600, 70, 130, 200, 200, 0),
                (5000, 0, 0, 0, 0, 4)
            ]
        );
        assert_eq!(
            sampler.sample_rules(&sources, 5001),
            Vec::<TrafficDeltaItem>::new()
        );
        sampler.recredit(&items);
        assert_eq!(sampler.sample_rules(&sources, 5100), items);
    }
}
