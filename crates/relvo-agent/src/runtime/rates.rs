//! Measure actual payload independently of WAL swaps. A bounded round-robin
//! lets a busy node report every active rule without an oversized heartbeat.
use crate::telemetry::RuleMetricsRegistry;
use relvo_core::metrics::RuleMetrics;
use relvo_proto::v1::{RuleRate, RuleSpec};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use uuid::Uuid;

const SAMPLES: usize = 1024;

#[derive(Default)]
pub(super) struct Rates(Mutex<History>);

#[derive(Default)]
struct History {
    next: Option<Uuid>,
    last: HashMap<Uuid, Sample>,
}

struct Sample {
    owner: Weak<RuleMetrics>,
    totals: (u64, u64),
    at: Instant,
    busy: bool,
}

fn bps(bytes: u64, elapsed: Duration) -> u64 {
    let ns = elapsed.as_nanos();
    if ns == 0 {
        return 0;
    }
    u64::try_from((u128::from(bytes) * 8_000_000_000) / ns).unwrap_or(u64::MAX)
}

impl Rates {
    pub(super) fn collect(
        &self,
        rules: &BTreeMap<Uuid, RuleSpec>,
        registry: &RuleMetricsRegistry,
    ) -> Vec<RuleRate> {
        self.sample(rules, registry, Instant::now())
    }

    fn sample(
        &self,
        rules: &BTreeMap<Uuid, RuleSpec>,
        registry: &RuleMetricsRegistry,
        at: Instant,
    ) -> Vec<RuleRate> {
        let mut history = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.last.retain(|id, _| rules.contains_key(id));
        let mut output = Vec::new();
        let start = history.next.take().unwrap_or_default();
        for (&id, _) in rules.range(start..).chain(rules.range(..start)) {
            if output.len() == SAMPLES {
                history.next = Some(id);
                break;
            }
            let Some(metrics) = registry.get(id) else {
                continue;
            };
            let totals = metrics.live_totals();
            let old = history
                .last
                .get(&id)
                .filter(|old| old.owner.ptr_eq(&Arc::downgrade(&metrics)));
            let (incoming, outgoing) = old.map_or((0, 0), |old| {
                let elapsed = at.saturating_duration_since(old.at);
                (
                    bps(totals.0.saturating_sub(old.totals.0), elapsed),
                    bps(totals.1.saturating_sub(old.totals.1), elapsed),
                )
            });
            let tcp = metrics.active_conns.load();
            let udp = metrics.active_udp_sessions.load();
            let busy = incoming != 0 || outgoing != 0 || tcp != 0 || udp != 0;
            if busy || old.is_some_and(|r| r.busy) {
                output.push(RuleRate {
                    rule_id: id.to_string(),
                    raw_in_bps: incoming,
                    raw_out_bps: outgoing,
                    active_tcp: tcp,
                    active_udp: udp,
                });
            }
            history.last.insert(
                id,
                Sample {
                    owner: Arc::downgrade(&metrics),
                    totals,
                    at,
                    busy,
                },
            );
        }
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_drains_never_steal_rate_samples_and_idle_emits_once() {
        let registry = RuleMetricsRegistry::new();
        let id = Uuid::new_v4();
        let rules = BTreeMap::from([(id, RuleSpec::default())]);
        let metrics = registry.metrics_for(id);
        let rates = Rates::default();
        let start = Instant::now();
        assert_eq!(
            rates.sample(&rules, &registry, start),
            Vec::<RuleRate>::new()
        );
        metrics.record_payload(1500, 2400, 0);
        let delta = metrics.drain_delta();
        assert_eq!((delta.raw_in, delta.raw_out), (1500, 2400));
        let rows = rates.sample(&rules, &registry, start + Duration::from_millis(500));
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].raw_in_bps, rows[0].raw_out_bps), (24000, 38400));
        assert_eq!(
            rates.sample(&rules, &registry, start + Duration::from_secs(1))[0].raw_in_bps,
            0
        );
        assert_eq!(
            rates.sample(&rules, &registry, start + Duration::from_secs(2)),
            Vec::<RuleRate>::new()
        );
    }
}
