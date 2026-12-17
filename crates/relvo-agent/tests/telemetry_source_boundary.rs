//! Observe the existing Agent sampler using only independent, in-memory counters.
//! Clock arguments here are drain times, not timestamps of individual bytes.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use relvo_agent::snapshot::Snapshot;
use relvo_agent::telemetry::{RuleMetricsRegistry, TrafficSampler};
use relvo_core::metrics::RuleMetrics;
use relvo_proto::v1::{EgressRulePolicy, LegRole, RuleSpec, TrafficDeltaItem};
use uuid::Uuid;

const RULE: Uuid = Uuid::from_u128(1);
const NODE: Uuid = Uuid::from_u128(2);
const OWNER: &str = "user-fixture";
const HOUR: i64 = 1_767_603_600; // 2026-01-05 09:00:00 UTC
const HALF: i64 = HOUR + 1800;
const NEXT_HOUR: i64 = HOUR + 3600;

// raw in, raw out, wire RX, wire TX, diagnostic; expected sums are hand-written.
type Counts = [u64; 5];
const HELD: Counts = [3, 11, 2, 7, 17];
const FRESH: Counts = [5, 6, 7, 8, 9];
const COMBINED: Counts = [8, 17, 9, 15, 26];

struct Source {
    live: Arc<RuleMetrics>,
    sampler: TrafficSampler,
    snapshot: Snapshot,
    reads: Arc<Mutex<Vec<(Uuid, Counts)>>>,
}

impl Source {
    fn new() -> Self {
        let registry = Arc::new(RuleMetricsRegistry::new());
        let live = registry.metrics_for(RULE);
        let resolver_registry = Arc::clone(&registry);
        let reads = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&reads);
        let sampler = TrafficSampler::with_resolver(
            NODE,
            registry,
            Arc::new(move |id| {
                let m = resolver_registry.metrics_for(id);
                // Single writer in this fixture. These are nondestructive,
                // separate loads on the canonical arc, not an atomic snapshot.
                observed.lock().unwrap().push((
                    id,
                    [
                        m.raw_in.load(),
                        m.raw_out.load(),
                        m.wire_rx.load(),
                        m.wire_tx.load(),
                        m.diag_bytes.load(),
                    ],
                ));
                m
            }),
        );
        let rule = RuleSpec {
            rule_id: RULE.to_string(),
            user_id: OWNER.to_owned(),
            ..Default::default()
        };
        let snapshot = Snapshot {
            cluster_epoch: "synthetic".to_owned(),
            config_version: 1,
            snapshot_hash: [0; 32],
            issued_at_unix: 0,
            rules: BTreeMap::from([(RULE, rule)]),
            egress: BTreeMap::new(),
        };
        Self {
            live,
            sampler,
            snapshot,
            reads,
        }
    }

    fn add(&self, [raw_in, raw_out, rx, tx, diag]: Counts) {
        self.live.raw_in.add(raw_in);
        self.live.raw_out.add(raw_out);
        self.live.wire_rx.add(rx);
        self.live.wire_tx.add(tx);
        self.live.diag_bytes.add(diag);
    }

    fn sample(&self, drain_at: i64) -> Vec<TrafficDeltaItem> {
        self.sampler.sample_snapshot(&self.snapshot, drain_at)
    }

    fn expect_one_live_read(&self, expected: Counts) {
        let mut reads = self.reads.lock().unwrap();
        assert_eq!(reads.as_slice(), &[(RULE, expected)]);
        reads.clear();
    }

    fn expect_empty_next(&self, drain_at: i64) {
        assert_eq!(self.sample(drain_at), Vec::<TrafficDeltaItem>::new());
        self.expect_one_live_read([0; 5]);
    }
}

fn ingress(
    sampled_at: i64,
    [raw_in, raw_out, wire_rx, wire_tx, diag_bytes]: Counts,
) -> TrafficDeltaItem {
    TrafficDeltaItem {
        rule_id: RULE.to_string(),
        user_id: OWNER.to_owned(),
        leg_role: i32::from(LegRole::Ingress),
        raw_in,
        raw_out,
        wire_rx,
        wire_tx,
        diag_bytes,
        period_hour_unix: sampled_at,
    }
}

#[test]
fn opposite_sides_of_the_half_hour_preserve_distinct_drain_times() {
    let before = Source::new();
    let after = Source::new();
    before.add(HELD);
    after.add(HELD);

    let a = before.sample(HALF - 1);
    let b = after.sample(HALF);
    assert_eq!(a, [ingress(HALF - 1, HELD)]);
    assert_eq!(b, [ingress(HALF, HELD)]);
    before.expect_one_live_read(HELD);
    after.expect_one_live_read(HELD);
    before.expect_empty_next(NEXT_HOUR);
    after.expect_empty_next(NEXT_HOUR);
}

#[test]
fn recredited_and_fresh_keep_their_own_times_and_live_sources() {
    let held = Source::new();
    held.add(HELD);
    let first = held.sample(HALF - 1);
    assert_eq!(first, [ingress(HALF - 1, HELD)]);
    held.expect_one_live_read(HELD);
    held.sampler.recredit(&first);
    held.add(FRESH);

    let single = Source::new();
    single.add(COMBINED);
    let mixed = held.sample(HALF);
    let once = single.sample(HALF);
    assert_eq!(mixed, [ingress(HALF - 1, HELD), ingress(HALF, FRESH)]);
    assert_eq!(once, [ingress(HALF, COMBINED)]);
    // Old bytes were already drained, not written back into the live counters.
    held.expect_one_live_read(FRESH);
    single.expect_one_live_read(COMBINED);
    held.expect_empty_next(NEXT_HOUR);
    single.expect_empty_next(NEXT_HOUR);
}

#[test]
fn crossing_the_hour_keeps_held_bytes_in_the_original_bucket() {
    let s = Source::new();
    s.add(HELD);
    let old = s.sample(NEXT_HOUR - 1);
    assert_eq!(old, [ingress(NEXT_HOUR - 1, HELD)]);
    s.expect_one_live_read(HELD);
    s.sampler.recredit(&old);
    s.add(FRESH);

    let items = s.sample(NEXT_HOUR);
    assert_eq!(items.len(), 2);
    assert!(items.contains(&ingress(NEXT_HOUR - 1, HELD)));
    assert!(items.contains(&ingress(NEXT_HOUR, FRESH)));
    s.expect_one_live_read(FRESH);
    s.expect_empty_next(NEXT_HOUR + 1);
}

#[test]
fn egress_only_snapshot_does_not_relabel_held_ingress() {
    let mut s = Source::new();
    s.add(HELD);
    let old = s.sample(HALF - 1);
    assert_eq!(old, [ingress(HALF - 1, HELD)]);
    s.expect_one_live_read(HELD);
    s.sampler.recredit(&old);
    // Synthetic in-memory context only; no signed configuration is applied.
    s.snapshot.rules.clear();
    s.snapshot.egress.insert(
        RULE,
        EgressRulePolicy {
            rule_id: RULE.to_string(),
            ..Default::default()
        },
    );
    s.add(FRESH);

    let items = s.sample(HALF);
    let egress = TrafficDeltaItem {
        user_id: String::new(),
        leg_role: i32::from(LegRole::Egress),
        ..ingress(HALF, FRESH)
    };
    assert_eq!(items.len(), 2);
    assert!(items.contains(&ingress(HALF - 1, HELD)));
    assert!(items.contains(&egress));
    s.expect_one_live_read(FRESH);
    s.expect_empty_next(NEXT_HOUR);
}
