use super::*;

fn initial() -> Reading {
    Reading {
        node: Uuid::new_v4(),
        session: Uuid::new_v4(),
        collected: 1_728_000_000 - 13,
        received: 1_728_000_000 - 13,
        uptime: 300,
        counter_epoch: 1,
        rx: 300,
        tx: 700,
        valid: true,
    }
}

fn later(r: Reading) -> Reading {
    Reading {
        collected: r.collected + 30,
        received: r.received + 30,
        uptime: r.uptime + 30,
        rx: r.rx + 101,
        tx: r.tx + 299,
        ..r
    }
}

#[test]
fn split_bytes_at_utc_boundaries_without_losing_rounding_remainders() {
    let mut recent = HashMap::new();
    let mut rows = Vec::new();
    let first = initial();
    let second = later(first);
    let third = later(second);
    for reading in [first, second, third, second, third] {
        reading.advance(&mut recent, 5, &mut rows);
    }
    let rows = aggregate(rows, HashMap::new());
    assert_eq!(rows.len(), 6);
    for label in ["minute", "hour", "day"] {
        let mut buckets: Vec<_> = rows.values().filter(|m| m.bucket_type == label).collect();
        buckets.sort_by_key(|m| m.bucket_start);
        let (prior, next) = (buckets[0], buckets[1]);
        assert_eq!((prior.observed_seconds, next.observed_seconds), (13, 47));
        assert_eq!((prior.rx_bytes, prior.tx_bytes), (43, 129));
        assert_eq!(
            (
                prior.rx_bytes + next.rx_bytes,
                prior.tx_bytes + next.tx_bytes
            ),
            (202, 598)
        );
        assert_eq!(prior.last_sample, next.first_sample);
        assert_eq!(
            (prior.first_sample, next.last_sample),
            (first.collected, third.collected)
        );
    }
}

#[test]
fn invalid_samples_reset_the_baseline_and_real_idle_seconds_count() {
    let first = initial();
    let second = later(first);
    for rejected in [
        Reading {
            valid: false,
            ..second
        },
        Reading {
            session: Uuid::new_v4(),
            ..second
        },
        Reading {
            uptime: 0,
            ..second
        },
        Reading {
            counter_epoch: 2,
            ..second
        },
        Reading {
            uptime: second.uptime + 3,
            ..second
        },
        Reading {
            rx: first.rx - 1,
            ..second
        },
        Reading {
            tx: first.tx - 1,
            ..second
        },
        Reading {
            tx: u64::MAX,
            ..second
        },
        Reading {
            received: second.collected - 61,
            ..second
        },
        Reading {
            collected: first.collected,
            ..second
        },
        later(second),
    ] {
        let mut recent = HashMap::new();
        let mut rows = Vec::new();
        first.advance(&mut recent, 1, &mut rows);
        rejected.advance(&mut recent, 1, &mut rows);
        assert!(rows.is_empty());
    }
    let mut recent = HashMap::new();
    let mut rows = Vec::new();
    let idle = Reading {
        rx: second.rx,
        tx: second.tx,
        ..later(second)
    };
    for r in [
        first,
        Reading {
            valid: false,
            ..second
        },
        second,
        idle,
    ] {
        r.advance(&mut recent, 1, &mut rows);
    }
    let rows = aggregate(rows, HashMap::new());
    assert_eq!(rows.len(), 3);
    assert!(
        rows.values()
            .all(|m| (m.observed_seconds, m.rx_bytes, m.tx_bytes) == (30, 0, 0))
    );
}

#[test]
fn bounded_tracking_reclaims_expired_nodes_without_joining_counters() {
    let first = initial();
    let second = initial();
    let mut recent = HashMap::new();
    let mut rows = Vec::new();
    first.advance(&mut recent, 1, &mut rows);
    second.advance(&mut recent, 1, &mut rows);
    assert!(recent.contains_key(&first.node));
    let third = later(later(later(second)));
    third.advance(&mut recent, 1, &mut rows);
    assert_eq!(recent.len(), 1);
    assert!(recent.contains_key(&second.node));
    assert!(rows.is_empty());
}

#[test]
fn restart_overlap_rejects_both_halves_but_keeps_the_next_fresh_interval() {
    let first = initial();
    let second = later(first);
    let third = later(second);
    let mut recent = HashMap::new();
    let mut pending = Vec::new();
    for r in [first, second, third] {
        r.advance(&mut recent, 1, &mut pending);
    }
    let through = HashMap::from([(first.node, first.collected + 11)]);
    let rows = aggregate(pending, through);
    assert_eq!(rows.len(), 3);
    for row in rows.into_values() {
        assert_eq!(
            (row.first_sample, row.last_sample),
            (second.collected, third.collected)
        );
        assert_eq!(
            (row.rx_bytes, row.tx_bytes, row.observed_seconds),
            (101, 299, 30)
        );
    }
}
