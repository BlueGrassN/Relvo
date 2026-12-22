use std::cmp::Reverse;
use std::num::NonZeroU8;
use std::time::Duration;

use relvo_proto::v1::DiagSegmentResult;
use tokio::time::Instant;

use crate::tcping::TcpingProbe;

/// Aggregated RTT statistics over a matrix window.
///
/// `samples` counts every row in the window (reachable or not);
/// `loss_ratio` is the unreachable share of `samples` (0.0 when
/// empty). `p95_ms` is the nearest-rank 95th percentile of
/// `latency_ms` over reachable rows with a finite latency (0.0 when
/// none). `jitter_ms` is the mean absolute difference between
/// successive reachable latencies ordered by sample time (0.0 with
/// fewer than two). Rows are latest-per-leg (see [`MatrixProbe::record`]),
/// so this is a current-matrix view, not a per-leg history.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MatrixStats {
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    pub p95_ms: f64,
    pub jitter_ms: f64,
    pub samples: usize,
    pub loss_ratio: f64,
}

/// Pure [`MatrixStats`] over `(sample time, segment)` pairs: rows
/// older than `window` relative to `now` are excluded.
#[must_use]
// Counts here are bounded by the matrix capacity (<=255 rows), far
// below f64's exact-integer range.
#[allow(clippy::cast_precision_loss)]
pub fn stats_over<'a>(
    rows: impl IntoIterator<Item = (Instant, &'a DiagSegmentResult)>,
    window: Duration,
    now: Instant,
) -> MatrixStats {
    let mut in_window: Vec<(Instant, &DiagSegmentResult)> = rows
        .into_iter()
        .filter(|(at, _)| now.saturating_duration_since(*at) < window)
        .collect();
    let samples = in_window.len();
    let loss_ratio = if samples == 0 {
        0.0
    } else {
        in_window.iter().filter(|(_, s)| !s.reachable).count() as f64 / samples as f64
    };
    in_window.retain(|(_, s)| s.reachable && s.latency_ms.is_finite());
    in_window.sort_by_key(|(at, _)| *at);
    let mut latencies: Vec<f64> = in_window.iter().map(|(_, s)| s.latency_ms).collect();
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95_ms = if latencies.is_empty() {
        0.0
    } else {
        // Nearest-rank: rank = ceil(0.95 * n), 1-based.
        let rank = (latencies.len() * 95).div_ceil(100);
        latencies[rank - 1]
    };
    let jitter_ms = if latencies.len() < 2 {
        0.0
    } else {
        let successive: Vec<f64> = in_window
            .windows(2)
            .map(|w| (w[1].1.latency_ms - w[0].1.latency_ms).abs())
            .collect();
        successive.iter().sum::<f64>() / successive.len() as f64
    };
    MatrixStats {
        min_ms: latencies.first().copied().unwrap_or_default(),
        avg_ms: latencies.iter().sum::<f64>() / latencies.len().max(1) as f64,
        max_ms: latencies.last().copied().unwrap_or_default(),
        p95_ms,
        jitter_ms,
        samples,
        loss_ratio,
    }
}

/// Latest observation per rule and directed leg, newest observation first.
#[derive(Debug)]
pub struct MatrixProbe {
    rows: Vec<TcpingProbe>,
    capacity: NonZeroU8,
    retention: Duration,
}

impl MatrixProbe {
    #[must_use]
    pub fn new(capacity: NonZeroU8, retention: Duration) -> Self {
        Self {
            rows: Vec::new(),
            capacity,
            retention,
        }
    }

    pub fn record(&mut self, sample: TcpingProbe) {
        // `hop_index` is part of the leg identity: the same from/to pair at a
        // different hop is a different segment and must not be deduplicated away.
        let same_leg = |row: &&mut TcpingProbe| {
            row.rule == sample.rule
                && row.segment.hop_index == sample.segment.hop_index
                && row.segment.from_node_id == sample.segment.from_node_id
                && row.segment.to_label == sample.segment.to_label
        };
        if let Some(old) = self.rows.iter_mut().find(same_leg) {
            if old.at < sample.at {
                *old = sample;
            }
        } else {
            self.rows.push(sample);
        }
        self.rows.retain(|row| row.at.elapsed() < self.retention);
        self.rows.sort_unstable_by_key(|row| Reverse(row.at));
        self.rows.truncate(usize::from(self.capacity.get()));
    }

    pub fn rows(&self) -> impl Iterator<Item = (&str, &TcpingProbe)> {
        self.rows.iter().filter_map(|row| {
            (row.at.elapsed() < self.retention).then_some((row.rule.as_str(), row))
        })
    }

    /// [`MatrixStats`] over the retained rows inside `window`
    /// (rows are already retention-pruned; `window` narrows further).
    #[must_use]
    pub fn stats(&self, window: Duration) -> MatrixStats {
        stats_over(
            self.rows.iter().map(|row| (row.at, row.segment())),
            window,
            Instant::now(),
        )
    }
}

#[cfg(test)]
mod tests {
    use relvo_proto::v1::DiagSegmentResult;
    use tokio::time::Instant;

    use super::*;

    fn probe(hop_index: u32, at: Instant) -> TcpingProbe {
        TcpingProbe {
            segment: DiagSegmentResult {
                hop_index,
                from_node_id: "from".into(),
                to_label: "to".into(),
                ..Default::default()
            },
            rule: "rule".into(),
            at,
            handshake: None,
        }
    }

    #[test]
    fn dedupe_key_includes_hop_index() {
        let now = Instant::now();
        let mut matrix = MatrixProbe::new(NonZeroU8::new(4).unwrap(), Duration::from_secs(60));
        matrix.record(probe(0, now));
        matrix.record(probe(1, now + Duration::from_millis(1)));
        assert_eq!(matrix.rows().count(), 2);
        // A newer sample for hop 0 replaces only the hop 0 row.
        matrix.record(probe(0, now + Duration::from_millis(2)));
        let hops: Vec<u32> = matrix
            .rows()
            .map(|(_, row)| row.segment().hop_index)
            .collect();
        assert_eq!(hops.len(), 2);
        assert!(hops.contains(&0) && hops.contains(&1));
        // A stale sample for hop 0 must not overwrite the newer hop 0 row.
        matrix.record(probe(0, now));
        assert_eq!(matrix.rows().count(), 2);
    }

    fn segment(latency_ms: f64, reachable: bool) -> DiagSegmentResult {
        DiagSegmentResult {
            latency_ms,
            reachable,
            ..Default::default()
        }
    }

    #[test]
    fn stats_exact_values_and_window() {
        let now = Instant::now();
        let rows = [
            (now - Duration::from_secs(50), segment(10.0, true)),
            (now - Duration::from_secs(40), segment(20.0, true)),
            (now - Duration::from_secs(30), segment(40.0, true)),
            (now - Duration::from_secs(20), segment(0.0, false)),
            // Older than the 60 s window below: excluded entirely.
            (now - Duration::from_secs(120), segment(999.0, true)),
        ];
        let stats = stats_over(
            rows.iter().map(|(at, s)| (*at, s)),
            Duration::from_secs(60),
            now,
        );
        // Reachable latencies in window {10,20,40}: p95 nearest-rank = 40;
        // jitter = mean(|20-10|, |40-20|) = 15; loss = 1/4.
        assert_eq!(stats.samples, 4);
        assert_eq!(stats.min_ms, 10.0);
        assert_eq!(stats.avg_ms, 70.0 / 3.0);
        assert_eq!(stats.max_ms, 40.0);
        assert_eq!(stats.p95_ms, 40.0);
        assert_eq!(stats.jitter_ms, 15.0);
        assert_eq!(stats.loss_ratio, 0.25);
        let empty = stats_over(
            std::iter::empty::<(Instant, &DiagSegmentResult)>(),
            Duration::from_secs(60),
            now,
        );
        assert_eq!(
            empty,
            MatrixStats {
                min_ms: 0.0,
                avg_ms: 0.0,
                max_ms: 0.0,
                p95_ms: 0.0,
                jitter_ms: 0.0,
                samples: 0,
                loss_ratio: 0.0,
            }
        );
    }
}
