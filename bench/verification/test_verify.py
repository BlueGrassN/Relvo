import unittest
from unittest.mock import patch

import verify


class CheckRollup(unittest.TestCase):
    def test_udp_uses_received_bytes_and_packet_weighted_loss(self):
        rows = [
            dict(seconds=3.0, path="relvo", rx_bytes=750_000_000, rx_gbps=2.0,
                 cli_cpu_cores=1.25, lost=lost, packets=packets)
            for lost, packets in [(2, 10), (1, 50), (0, 40)]
        ]
        self.assertEqual(verify.summarize(rows, True), dict(
            median_gbps=2.0, median_cpu_cores=1.25, loss_pct=3.0, lost=3, packets=100
        ))
        rows[1]["rx_bytes"] = 500_000_000
        with self.assertRaisesRegex(ValueError, "receiver"):
            verify.summarize(rows, True)

    def test_missing_path_or_round_fails(self):
        with self.assertRaisesRegex(ValueError, "coverage"):
            verify.verify_throughput([])

    @patch.multiple(verify, PAIRS=20, RULES=2)
    def test_challenges_wrap_after_ten_cohorts_and_require_both_legs(self):
        scale = [dict(event="scale", rules=2, pairs=20, backends=32, idle_s=5, hold_s=120)]
        for label in ["initial", "final"]:
            scale.append(dict(event="verified", phase=label, rules=2, pairs=20,
                              sha256=verify.digest([label.encode()], 0, 20)))
        for name in ["before_idle", "after_idle", "after_hold", "drained"]:
            count = 0 if name == "drained" else 20
            scale.append(dict(event="snapshot", phase=name, ingress=count, egress=count,
                              listeners=2, cli_fds=2 + 2 * count, rss_bytes=500))
        usage = [dict(event="start", ticks_per_second=100, initial_ticks=2)]
        for period in range(12):
            phases = [b"hold" + tick.to_bytes(8, "big")
                      for tick in range(period * 10, (period + 1) * 10)]
            scale.append(dict(event="hold", period=period + 1, active=2, verified=20,
                              cohort=period % 10, cli_fds=42, rss_bytes=900,
                              elapsed_s=10 * (period + 1),
                              sha256=verify.digest(phases, 2 * (period % 10), 2)))
            usage.append(dict(event="hold", period=period + 1, elapsed_s=10 * (period + 1),
                              ticks=2 + 250 * (period + 1), cumulative_cores=0.25))
        usage.append(dict(event="complete", periods=12))
        totals = verify.verify_scale(scale, usage)
        self.assertEqual((totals["roundtrips"], totals["cli_cores"]), (280, 0.25))
        scale[-1]["sha256"] = scale[-11]["sha256"]
        with self.assertRaisesRegex(ValueError, "digest"):
            verify.verify_scale(scale, usage)
        scale[5]["egress"] = 0
        with self.assertRaisesRegex(ValueError, "endpoint"):
            verify.verify_scale(scale, usage)


if __name__ == "__main__":
    unittest.main()
