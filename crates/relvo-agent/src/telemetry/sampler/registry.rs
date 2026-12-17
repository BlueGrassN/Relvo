//! Enrolled counters and the final drains of superseded billing identities.
use std::collections::HashMap;
use std::sync::{Arc, RwLock, Weak};

use relvo_core::metrics::RuleMetrics;
use relvo_proto::v1::TrafficDeltaItem;
use tracing::warn;
use uuid::Uuid;

use super::sample_one;
use crate::diag::DiagState;

#[derive(Debug, Default)]
pub struct RuleMetricsRegistry {
    metrics: RwLock<Registry>,
}

#[derive(Debug, Default)]
struct Registry {
    rules: HashMap<Uuid, Arc<RuleMetrics>>,
    // Explicit gauge-only evictions outside the runtime have no owner metadata.
    draining: Vec<Weak<RuleMetrics>>,
    // Detached from lookup by UUID. One record per still-referenced billing
    // source, not per packet, connection, snapshot revision or sampling tick.
    retired: Vec<Retired>,
}

#[derive(Debug)]
struct Retired {
    id: Uuid,
    user_id: String,
    leg_role: i32,
    metrics: Arc<RuleMetrics>,
}

impl Registry {
    fn billable(&self) -> impl Iterator<Item = &Arc<RuleMetrics>> {
        self.rules
            .values()
            .chain(self.retired.iter().map(|r| &r.metrics))
    }
}

fn read_map(registry: &RuleMetricsRegistry) -> std::sync::RwLockReadGuard<'_, Registry> {
    registry
        .metrics
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_map(registry: &RuleMetricsRegistry) -> std::sync::RwLockWriteGuard<'_, Registry> {
    registry
        .metrics
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl RuleMetricsRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stable per-rule arc, created on first use. Bounded by the enrolled
    /// rule set (finite snapshot), never by wire input.
    #[must_use]
    pub fn metrics_for(&self, rule_id: Uuid) -> Arc<RuleMetrics> {
        if let Some(existing) = read_map(self).rules.get(&rule_id) {
            return existing.clone();
        }
        let mut map = write_map(self);
        map.rules
            .entry(rule_id)
            .or_insert_with(|| Arc::new(RuleMetrics::default()))
            .clone()
    }

    /// Adopt an externally owned arc (e.g. `DiagState::metrics_for`) as
    /// the canonical arc for `rule_id`. If an arc already exists it wins
    /// and is returned, so identity stays stable for live engine borrows.
    #[must_use]
    pub fn register(&self, rule_id: Uuid, metrics: &Arc<RuleMetrics>) -> Arc<RuleMetrics> {
        let mut map = write_map(self);
        let Registry {
            rules, draining, ..
        } = &mut *map;
        let existing = rules.entry(rule_id).or_insert_with(|| {
            // Re-enrolling a rule can restore the same diag-owned arc.
            draining.retain(|old| old.as_ptr() != Arc::as_ptr(metrics));
            metrics.clone()
        });
        if !Arc::ptr_eq(existing, metrics) {
            warn!(
                rule_id = %rule_id,
                "metrics arc registration discarded: a different arc is already canonical (split-brain guard)"
            );
        }
        existing.clone()
    }

    /// Lookups and retirement always take the registry lock before the
    /// diagnostic index. A late lookup cannot re-register a detached arc.
    pub(crate) fn resolve(&self, diag: &DiagState, id: Uuid) -> Arc<RuleMetrics> {
        if let Some(metrics) = self.get(id) {
            return metrics;
        }
        let mut map = write_map(self);
        if let Some(metrics) = map.rules.get(&id) {
            return metrics.clone();
        }
        let metrics = diag.metrics_for(id).unwrap_or_else(|error| {
            warn!(%error, %id, "diagnostic metrics unavailable, using runtime counters");
            Arc::default()
        });
        map.draining
            .retain(|old| old.as_ptr() != Arc::as_ptr(&metrics));
        map.rules.insert(id, metrics.clone());
        metrics
    }

    pub(super) fn retire(&self, diag: &DiagState, id: Uuid, user_id: &str, leg_role: i32) {
        let mut map = write_map(self);
        let canonical = map.rules.remove(&id);
        let diagnostic = diag.detach_metrics(id).filter(|candidate| {
            !canonical
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, candidate))
        });
        for metrics in canonical.into_iter().chain(diagnostic) {
            map.draining
                .retain(|old| old.as_ptr() != Arc::as_ptr(&metrics));
            map.retired.push(Retired {
                id,
                user_id: user_id.to_owned(),
                leg_role,
                metrics,
            });
        }
    }

    pub(super) fn drain_retired(&self, now: i64, items: &mut Vec<TrafficDeltaItem>) {
        let mut map = write_map(self);
        for Retired {
            id,
            user_id,
            leg_role,
            metrics,
        } in std::mem::take(&mut map.retired)
        {
            // Test ownership BEFORE sampling. A writer may add bytes and
            // drop its final Arc between a sample and a subsequent check.
            // try_unwrap synchronizes with the last drop and excludes any
            // future weak upgrade, including when only probes remain.
            match Arc::try_unwrap(metrics) {
                Ok(last) => items.extend(sample_one(&last, id, &user_id, leg_role, now)),
                Err(metrics) => {
                    items.extend(sample_one(&metrics, id, &user_id, leg_role, now));
                    map.retired.push(Retired {
                        id,
                        user_id,
                        leg_role,
                        metrics,
                    });
                }
            }
        }
    }

    /// Evict unscoped registry entries. The runtime first detaches any
    /// billable records into the retirement ledger with their owners.
    pub fn evict_except(&self, keep: &std::collections::HashSet<Uuid>) {
        let mut map = write_map(self);
        let Registry {
            rules, draining, ..
        } = &mut *map;
        draining.retain(|old| {
            old.upgrade()
                .is_some_and(|m| !m.active_udp_sessions.is_drained())
        });
        rules.retain(|rule_id, metrics| {
            let enrolled = keep.contains(rule_id);
            if !enrolled && !metrics.active_udp_sessions.is_drained() {
                draining.push(Arc::downgrade(metrics));
            }
            enrolled
        });
    }

    #[must_use]
    pub fn get(&self, rule_id: Uuid) -> Option<Arc<RuleMetrics>> {
        read_map(self).rules.get(&rule_id).cloned()
    }

    #[must_use]
    pub fn rule_ids(&self) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = read_map(self).rules.keys().copied().collect();
        ids.sort();
        ids
    }

    /// Cheap, non-destructive threshold probe over only registered arcs.
    /// Stop as soon as a real sample could warrant an early WAL flush.
    pub(super) fn early_bytes_ready(&self, threshold: u64) -> bool {
        let mut bytes = 0_u64;
        for metrics in read_map(self).billable() {
            let (rx, tx) = metrics.wire_totals();
            bytes = bytes
                .saturating_add(metrics.raw_in.load())
                .saturating_add(metrics.raw_out.load())
                .saturating_add(rx)
                .saturating_add(tx)
                .saturating_add(metrics.diag_bytes.load());
            if bytes != 0 && bytes >= threshold {
                return true;
            }
        }
        false
    }

    /// Control the extra reports by payload, not diagnostic or wire bytes.
    pub(super) fn payload_ready(&self, ids: &[Uuid], threshold: u64) -> bool {
        let map = read_map(self);
        let mut bytes = 0_u64;
        for metrics in ids.iter().filter_map(|id| map.rules.get(id)) {
            bytes = bytes
                .saturating_add(metrics.raw_in.load())
                .saturating_add(metrics.raw_out.load());
            if bytes >= threshold {
                return true;
            }
        }
        false
    }

    /// Sum of sampled `active_conns` across registered rules (saturating).
    #[must_use]
    pub fn total_active_conns(&self) -> u32 {
        self.active_counts().0
    }

    /// Sample both gauges under one registry read, without draining bytes.
    pub(crate) fn active_counts(&self) -> (u32, u32) {
        let map = read_map(self);
        let mut tcp = 0_u64;
        let mut udp = 0_u64;
        for metrics in map.billable() {
            tcp = tcp.saturating_add(metrics.active_conns.load());
            udp = udp.saturating_add(metrics.active_udp_sessions.load());
        }
        for metrics in map.draining.iter().filter_map(Weak::upgrade) {
            udp = udp.saturating_add(metrics.active_udp_sessions.load());
        }
        (
            u32::try_from(tcp).unwrap_or(u32::MAX),
            u32::try_from(udp).unwrap_or(u32::MAX),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_tracks_producers_and_preserves_the_final_sample_before_removal() {
        let diag = DiagState::new();
        let registry = RuleMetricsRegistry::new();
        let mut items = Vec::new();
        let survivor = registry.resolve(&diag, Uuid::nil());
        registry.retire(&diag, Uuid::nil(), "owner", 1);
        for n in 1..=256 {
            let id = Uuid::from_u128(n);
            let active = registry.resolve(&diag, id);
            assert!(Arc::ptr_eq(&active, &diag.metrics_for(id).unwrap()));
            let probe = Arc::downgrade(&active);
            registry.retire(&diag, id, "owner", 1);
            active.add_forwarded(3);
            assert!(registry.early_bytes_ready(6));
            assert!(!registry.early_bytes_ready(7));
            drop(active);
            registry.drain_retired(3600, &mut items);
            assert!(probe.upgrade().is_none());
            assert!(!registry.early_bytes_ready(1));
            assert_eq!(read_map(&registry).retired.len(), 1);
        }
        assert_eq!(items.len(), 256);
        assert!(items.iter().all(|i| (i.wire_rx, i.wire_tx) == (3, 3)));
        survivor.raw_in.add(15);
        drop(survivor);
        registry.drain_retired(7200, &mut items);
        assert_eq!(items.len(), 257);
        let last = &items[256];
        assert_eq!((last.raw_in, last.period_hour_unix), (15, 7200));
        assert!(read_map(&registry).retired.is_empty());
    }
}
