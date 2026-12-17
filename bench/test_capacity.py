"""Negative and accounting checks for the capacity driver, without network I/O."""

from contextlib import nullcontext
from copy import deepcopy
from hashlib import sha256
import io
import tomllib
import unittest
from unittest.mock import Mock, patch

import capacity
import capacity_iperf as iperf
import capacity_queues as queues
import capacity_scale as scale


class TestScale(unittest.TestCase):
    def test_configuration_contains_individual_routes(self):
        raw = capacity.configuration([1000, 1001, 1002], [2000, 2001], "tcp")
        rules = tomllib.loads(raw.decode())["rules"]
        self.assertEqual([row["target_port"] for row in rules], [2000, 2001, 2000])
        self.assertEqual(len({row["id"] for row in rules}), 3)
        self.assertEqual(len({row["listen"] for row in rules}), 3)
        self.assertTrue(all(row["allow_private_lan"] for row in rules))

    def test_no_open_network(self):
        with patch("capacity.os.getpid", return_value=42), self.assertRaises(ValueError):
            capacity.check_namespace()

    def test_memory_guard_before_allocation(self):
        with patch("capacity_scale.available_bytes", return_value=3 * scale.GIB):
            with self.assertRaisesRegex(RuntimeError, "memory"):
                scale.check_resources(100_000, 10_000, 32, Mock())

    def test_tcp_table_excludes_backend_and_time_wait(self):
        rows = io.StringIO(
            "0: 0100007F:1000 00000000:0000 0A x\n"
            "1: 0100007F:2000 00000000:0000 0A x\n"
            "2: 0100007F:1000 0100007F:4000 01 x\n"
            "3: 0100007F:4000 0100007F:1000 01 x\n"
            "4: 0100007F:5000 010012C6:2000 01 x\n"
            "5: 0100007F:2000 0100007F:5000 01 x\n"
            "6: 0100007F:5001 010012C6:2000 06 x\n"
        )
        self.assertEqual(scale.count_tcp(rows, [4096], [8192]), (1, 1, 1))

    def test_sockets_grouped_by_inode_and_port(self):
        rows = io.StringIO(
            "5: 0100007F:1000 00000000:0000 07 00000000:0000001A 00:0 0 0 0 132 2 0 5\n"
            "5: 0100007F:1000 00000000:0000 07 00000000:0000000B 00:0 0 0 0 136 2 0 8\n"
            "5: 0100007F:1000 0100007F:2000 01 00000000:0000000C 00:0 0 0 0 144 2 0 9\n"
            "6: 0100007F:2000 00000000:0000 07 00000000:00000000 00:0 0 0 0 172 2 0 7\n"
        )
        self.assertEqual(queues.queues(rows, 4096), {"132": (26, 5), "136": (11, 8)})

    def test_worker_override_is_process_wide(self):
        raw = capacity.configuration([1000], [2000], "tcp_udp", 16)
        self.assertEqual(tomllib.loads(raw.decode())["udp_workers"], 16)

    def test_partial_reads_and_eof(self):
        sock = Mock()
        sock.recv.side_effect = [b"a", b"bc", b""]
        self.assertEqual(scale.read_exact(sock, 3), b"abc")
        with self.assertRaisesRegex(ValueError, "premature EOF"):
            scale.read_exact(sock, 32)

    def test_corruption_and_replay_rejected(self):
        sock = Mock()
        for request in (scale.challenge(0, b"initial"), scale.challenge(1, b"final")):
            sock.recv.return_value = request
            with self.assertRaisesRegex(ValueError, "incorrect reply"):
                scale.validate_replies([0], [sock], b"final", sha256())

    def test_swapped_backend_rejected(self):
        clients, peers = [Mock(), Mock()], [Mock(), Mock()]
        peers[0].recv.return_value = scale.challenge(1, b"final")
        with self.assertRaisesRegex(ValueError, "target 0"):
            scale.exchange(range(2), clients, peers, b"final", sha256())

    def test_sustained_cohorts_rotate_and_never_reuse_challenges(self):
        emit = Mock()
        with patch.object(scale, "exchange") as exchange, patch.object(scale, "sleep"), \
                patch.object(scale, "usage", return_value=(100, 200)), \
                patch.object(scale, "available_bytes", return_value=10 * scale.GIB):
            scale.sustain(Mock(), [Mock()] * 20, [Mock()] * 20, 120, emit)
        self.assertEqual(len(exchange.call_args_list), 120)
        self.assertEqual(len({call.args[3] for call in exchange.call_args_list}), 120)
        for tick, call in enumerate(exchange.call_args_list):
            first = (tick // 10 % 10) * 2
            self.assertEqual(list(call.args[0]), [first, first + 1])
        self.assertEqual(emit.call_count, 12)

    def test_trailing_bytes_rejected(self):
        clients, peers = [Mock()], [Mock()]
        peers[0].recv.return_value = b""
        clients[0].recv.return_value = b"!"
        with self.assertRaisesRegex(ValueError, "trailing bytes at client"):
            scale.finish(range(1), clients, peers)


class TestIperf(unittest.TestCase):
    def setUp(self):
        self.client = {
            "start": {"test_start": dict(protocol="TCP", num_streams=1, duration=3, omit=1)},
            "end": {
                "streams": [{}], "sum_sent": dict(bits_per_second=9000, retransmits=3),
                "sum_received": dict(seconds=3, bytes=3000, bits_per_second=8000),
            },
        }
        self.receiver = deepcopy(self.client)

    def parse(self):
        return iperf.validate_result(self.client, self.receiver, "TCP", 1, 3)

    def test_receiver_rate_not_sender_sum(self):
        result = self.parse()
        self.assertEqual(result["rx_gbps"], 8000 / 1e9)
        self.assertEqual(result["retransmits"], 3)

    def test_reported_failure(self):
        self.receiver["error"] = "interrupted"
        with self.assertRaisesRegex(ValueError, "interrupted"):
            self.parse()

    def test_truncated_run(self):
        self.receiver["end"]["sum_received"]["seconds"] = 2
        with self.assertRaisesRegex(ValueError, "interval"):
            self.parse()

    def test_mismatched_byte_totals(self):
        self.receiver["end"]["sum_received"]["bytes"] += 1
        with self.assertRaisesRegex(ValueError, "byte totals"):
            self.parse()

    def test_wrong_stream_count(self):
        self.client["end"]["streams"].clear()
        with self.assertRaisesRegex(ValueError, "settings"):
            self.parse()

    def test_invalid_udp_packet_counts_rejected(self):
        for report in (self.client, self.receiver):
            report["start"]["test_start"]["protocol"] = "UDP"
            report["end"]["sum_received"].update(packets=100, lost_packets=101)
        with self.assertRaisesRegex(ValueError, "packet counters"):
            iperf.validate_result(self.client, self.receiver, "UDP", 1, 3)

    def test_loss_weighted_by_datagrams(self):
        summary = iperf.summarize([
            dict(rx_gbps=1, packets=100, lost=2),
            dict(rx_gbps=3, packets=900, lost=3),
        ])
        self.assertEqual(summary, dict(median_gbps=2, min_gbps=1, loss_pct=0.5))

    def test_queue_probe_measures_automatic_and_explicit_forwarding_separately(self):
        child = Mock()
        relay = Mock(side_effect=lambda *args: nullcontext(child))
        emit = Mock()
        result = dict(rx_gbps=2, packets=100, lost=1, cli_queue_drops=[1],
                      cli_middle_drops=1, kernel_rcvbuf_errors=1)
        with patch.object(iperf, "endpoints", return_value=(1000, 2000)), \
                patch.object(iperf, "sample", return_value=result) as sample:
            iperf.probe_queues("iperf", "relvo", relay, emit)
        traces = []
        for config, test, record in zip(relay.call_args_list, sample.call_args_list,
                                        emit.call_args_list[:20], strict=True):
            workers = record.kwargs["workers"]
            self.assertEqual(config.args[-1], workers or None)
            self.assertEqual(test.args[4:], (workers != 0, 8, 250, 3, workers or 0))
            traces.append(workers)
        self.assertEqual(len(traces), 20)
        for offset in range(0, 20, 4):
            self.assertCountEqual(traces[offset:offset + 4], [0, None, 4, 16])
        self.assertEqual([item.kwargs["queue_drops"] for item in emit.call_args_list[20:]],
                         [5, 5, 5, 5])

    def test_empty_automatic_listener_set_fails_before_client_start(self):
        with patch.object(queues, "capture", return_value=({}, 0)), \
                self.assertRaisesRegex(RuntimeError, "socket count"):
            queues.probe([], 1000, 0, 5)
