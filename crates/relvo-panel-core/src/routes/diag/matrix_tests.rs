// Isolated matrix-statistics regression tests.
#[cfg(test)]
mod matrix_stats {
    use super::super::*;

    #[test]
    fn stats_exact_values_and_window() {
        let now = tokio::time::Instant::now();
        let seg = |latency_ms: f64, reachable: bool| DiagSegmentResult {
            latency_ms,
            reachable,
            ..Default::default()
        };
        let rows = vec![
            (now - Duration::from_secs(50), seg(10.0, true)),
            (now - Duration::from_secs(40), seg(20.0, true)),
            (now - Duration::from_secs(30), seg(40.0, true)),
            (now - Duration::from_secs(20), seg(0.0, false)),
            (now - Duration::from_secs(120), seg(999.0, true)),
        ];
        let stats = matrix_stats_over(&rows, Duration::from_secs(60), now);
        assert_eq!(stats.samples, 4);
        assert_eq!(stats.p95_ms, 40.0);
        assert_eq!(stats.jitter_ms, 15.0);
        assert_eq!(stats.loss_ratio, 0.25);
    }
}
