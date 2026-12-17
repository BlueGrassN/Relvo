"""Offline tests for the real-process benchmark's acceptance and accounting."""
import contextlib
import hashlib
import io
import json
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import delta_ack as ack


class StatusTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE node (id BLOB PRIMARY KEY, config_version INTEGER);
            CREATE TABLE route_node_status (route_id BLOB, node_id BLOB, state TEXT,
                applied_version INTEGER, last_error TEXT);
        """)
        self.route, self.node = uuid4(), uuid4()
        self.db.execute("INSERT INTO node VALUES (?, 8)", (self.node.bytes,))
        self.db.execute("INSERT INTO route_node_status VALUES (?, ?, 'synced', 8, '')",
                        (self.route.bytes, self.node.bytes))

    def test_exact_keys(self):
        self.assertEqual(ack.status(self.db, str(self.route), str(self.node)), (8, 8, "synced"))
        for route, node in [(self.route, uuid4()), (uuid4(), self.node)]:
            with self.assertRaisesRegex(ack.InvalidSample, "missing_route_or_agent"):
                ack.status(self.db, str(route), str(node))

    def test_failed_or_error_bearing_status(self):
        for state, error in [("failed", ""), ("unknown", ""), ("synced", "bind failed")]:
            self.db.execute("UPDATE route_node_status SET state=?, last_error=?", (state, error))
            with self.assertRaisesRegex(ack.InvalidSample, "agent_error"):
                ack.status(self.db, str(self.route), str(self.node))

    @patch.object(ack.time, "sleep")
    @patch.object(ack.time, "monotonic_ns", side_effect=[110, 120, 135])
    def test_waits_for_fresh_synced_ack(self, clock, sleep):
        read = Mock(side_effect=[(8, 7, "synced"), (8, 8, "pending"), (8, 8, "synced")])
        self.assertEqual(ack.wait_ack(read, 7, 100), 35)
        self.assertEqual(sleep.call_count, 2)

    def test_skips_and_regressions_fail(self):
        for current, applied in [(9, 9), (7, 7), (8, 9), (8, 6)]:
            with self.assertRaisesRegex(ack.InvalidSample, "unexpected_"):
                ack.wait_ack(lambda: (current, applied, "synced"), 7, ack.time.monotonic_ns())

    @patch.object(ack.time, "monotonic_ns", return_value=ack.TIMEOUT_NS)
    def test_late_and_stale_timeout(self, clock):
        for applied in (7, 8):
            with self.assertRaisesRegex(ack.InvalidSample, "ack_timeout"):
                ack.wait_ack(lambda: (8, applied, "synced"), 7, 0)


def frame(kind=2, signature=True, operation=b"\x1a\x03\x0a\x01r"):
    # Version 7 -> 8, defaulting to an upsert of rule "r".
    body = bytes([kind]) + b"\x10\x07\x18\x08\x22" + bytes([len(operation)]) + operation
    body += b"\x2a\x20" + b"h" * 32
    if signature:
        body += b"\x32\x40" + b"s" * 64
    return len(body).to_bytes(4, "big") + body + hashlib.sha256(body).digest()[:16]


class EvidenceTest(unittest.TestCase):
    def test_only_a_rule_upsert_counts_as_route_evidence(self):
        for operation in [b"\x22\x03\x0a\x01r", b"\x2a\x01r", b"\x32\x01r", b""]:
            with self.assertRaisesRegex(ack.InvalidSample, "missing_route_upsert"):
                ack.check_delta(frame(operation=operation), 7, "r")

    def test_in_progress_append(self):
        record = frame()
        for length in range(len(record)):
            self.assertFalse(ack.check_delta(record[:length], 7, "r"))
        self.assertTrue(ack.check_delta(record, 7, "r"))

    def test_snapshot_corruption_missing_signature_wrong_route_or_version(self):
        for data, version, route, reason in [
            (frame(1), 7, "r", "expected_delta"),
            (frame() + frame(), 7, "r", "extra_wal_data"),
            (frame()[:-1] + b"x", 7, "r", "wal_checksum"),
            (frame(signature=False), 7, "r", "invalid_signed_delta"),
            (frame(), 7, "other", "missing_route_upsert"),
            (frame(), 6, "r", "wrong_delta_version"),
        ]:
            with self.assertRaisesRegex(ack.InvalidSample, reason):
                ack.check_delta(data, version, route)

    def test_truncated_and_unbounded_fields(self):
        for data in [b"\x08\x80", b"\x12\x10x", b"\x80" * 10, b"\x07"]:
            with self.assertRaises(ack.InvalidSample):
                ack.fields(data)


class ReportTest(unittest.TestCase):
    def report(self, change, enforce=True):
        options = SimpleNamespace(warmups=2, samples=50, enforce_target=enforce)
        output = io.StringIO()
        with patch.object(ack, "benchmark", lambda _, report: ack.collect(report, change)), \
                contextlib.redirect_stdout(output):
            code = ack.run(options)
        return code, json.loads(output.getvalue())

    def test_nearest_rank_excludes_warmup(self):
        code, result = self.report(lambda i: (i - 1 if i >= 2 else 900) * ack.MS)
        self.assertEqual(code, 0)
        self.assertEqual((result["p50_ms"], result["p95_ms"], result["max_ms"]), (25, 48, 50))
        self.assertEqual(result["samples_ms"], list(range(1, 51)))

    def test_strict_threshold_and_report_only(self):
        for enforce, expected in [(True, 2), (False, 0)]:
            code, result = self.report(lambda i: ack.TARGET_NS, enforce)
            self.assertEqual(code, expected)
            self.assertFalse(result["target_met"])

    def test_failure_never_reports_partial_percentiles_or_raw_errors(self):
        for fail_at in (0, 1, 2, 51):
            def change(i):
                if i == fail_at:
                    raise AssertionError("private response")
                return ack.MS
            code, result = self.report(change, enforce=False)
            self.assertEqual(code, 1)
            self.assertEqual(result["failures"], 1)
            self.assertEqual(result["completed"], max(0, fail_at - 2))
            self.assertNotIn("p95_ms", result)
            self.assertNotIn("private response", str(result))


if __name__ == "__main__":
    unittest.main()
