"""Offline pipeline regression tests: no TCP connections, servers or forwarders."""

import asyncio
from contextlib import contextmanager, nullcontext, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from compare import Echo, PIPELINE_CLOSE_TIMEOUT, PIPELINE_WINDOW, compare, exchange, pipelined_exchange, ready


class MemoryPeer(asyncio.StreamReader):
    """An in-memory reader and writer. Even the last window echoes on a later turn."""

    def __init__(self):
        super().__init__()
        self.reply = self.feed_data
        self.sent = []
        self.received = 0
        self.peak = 0
        self.events = []

    def write(self, block):
        self.sent.append(block)
        self.peak = max(self.peak, len(self.sent) - self.received)
        asyncio.get_running_loop().call_soon(self.reply, block)

    async def drain(self):
        pass  # No backpressure except the driver's window.

    async def readexactly(self, n):
        block = await super().readexactly(n)
        self.received += 1
        return block

    def write_eof(self):
        self.events.append(("fin", self.received))
        asyncio.get_running_loop().call_soon(self.feed_eof)

    async def read(self, n):
        if not self.events:
            raise AssertionError("final EOF read before FIN")
        self.events.append(("read", n))
        return await super().read(n)

    def close(self):
        self.events.append("close")

    async def wait_closed(self):
        self.events.append("wait_closed")


class StalledClosePeer(MemoryPeer):
    def __init__(self):
        super().__init__()
        self.transport = self
        self.closing = asyncio.Event()
        self.close_waiter = asyncio.get_running_loop().create_future()
        self.close_confirmed = False

    async def wait_closed(self):
        await super().wait_closed()
        self.closing.set()
        await self.close_waiter
        self.close_confirmed = True

    def abort(self):
        self.events.append("abort")


class BrokenClosePeer(MemoryPeer):
    async def wait_closed(self):
        await super().wait_closed()
        raise ConnectionResetError("close failed")


async def readiness_probe(address, _):
    await ready([], address[1])


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, peer, blocks, *, run=pipelined_exchange, **options):
        before = asyncio.all_tasks()
        with patch("compare.asyncio.open_connection", side_effect=[(peer, peer)]):
            try:
                await run(("memory", 0), blocks, **options)
            finally:
                self.assertEqual(peer.events[-2:], ["close", "wait_closed"])
                self.assertEqual(asyncio.all_tasks() - before, set())

    async def test_ready_retries_failed_close_after_correct_echo_and_eof(self):
        bad, good = BrokenClosePeer(), MemoryPeer()
        with patch("compare.asyncio.open_connection", side_effect=[(bad, bad), (good, good)]) as connect:
            await ready([], 0)
        self.assertEqual(connect.await_count, 2)
        for peer in (bad, good):
            self.assertEqual(peer.sent, [b"bench-ready"])
            self.assertEqual(peer.events, [("fin", 1), ("read", 1), "close", "wait_closed"])

    async def test_probe_keeps_payload_error_when_close_also_fails(self):
        peer = BrokenClosePeer()
        peer.reply = lambda _: peer.feed_data(b"bad!")
        with self.assertRaisesRegex(ValueError, "^echo payload mismatch$") as caught:
            await self.exchange(peer, [b"echo"], run=exchange)
        self.assertIn("close failed", caught.exception.__notes__[0])
        self.assertEqual(peer.events, ["close", "wait_closed"])

    async def test_delayed_last_window_before_fin_then_eof(self):
        for window in (1, 2, PIPELINE_WINDOW):
            with self.subTest(window=window):
                peer = MemoryPeer()
                blocks = [i.to_bytes(2, "big") for i in range(2 * window)]
                options = {} if window == PIPELINE_WINDOW else {"window": window}
                await self.exchange(peer, blocks, **options)
                self.assertEqual(peer.sent, blocks)
                self.assertEqual(peer.peak, window)
                self.assertEqual(peer.events, [("fin", len(blocks)), ("read", 1), "close", "wait_closed"])

    async def test_last_byte_corrupt(self):
        peer = MemoryPeer()
        peer.reply = lambda block: peer.feed_data(b"las!" if block == b"last" else block)
        with self.assertRaisesRegex(ValueError, "echo payload mismatch"):
            await self.exchange(peer, [b"first", b"last"])
        self.assertEqual(peer.events, ["close", "wait_closed"])

    async def test_short_read_cancels_blocked_writer(self):
        peer = MemoryPeer()

        def truncate(block):
            peer.feed_data(block[:-1])
            peer.feed_eof()

        peer.reply = truncate
        with self.assertRaises(asyncio.IncompleteReadError) as error:
            await self.exchange(peer, [b"first", b"last"], window=1)
        self.assertEqual(error.exception.partial, b"firs")
        self.assertEqual(peer.sent, [b"first"])
        self.assertEqual(peer.events, ["close", "wait_closed"])

    async def test_trailing_byte(self):
        peer = MemoryPeer()
        peer.reply = lambda block: peer.feed_data(block + b"!")
        with self.assertRaisesRegex(ValueError, "unexpected trailing echo bytes"):
            await self.exchange(peer, [b"echo"])
        self.assertEqual(peer.events, [("fin", 1), ("read", 1), "close", "wait_closed"])

    async def test_stall_timeout(self):
        peer = MemoryPeer()
        # Expire the caller's deadline once the window fills, without a timed sleep.
        with self.assertRaises(TimeoutError):
            async with asyncio.timeout(None) as deadline:
                peer.reply = lambda _: deadline.reschedule(asyncio.get_running_loop().time())
                await self.exchange(peer, [b"first", b"last"], window=1)
        self.assertEqual(peer.sent, [b"first"])
        self.assertEqual(peer.events, ["close", "wait_closed"])

    async def test_caller_cancellation(self):
        peer = MemoryPeer()
        peer.reply = lambda _: task.cancel()
        task = asyncio.create_task(self.exchange(peer, [b"first", b"last"], window=1))
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(peer.sent, [b"first"])
        self.assertEqual(peer.events, ["close", "wait_closed"])

    async def test_cancellation_during_successful_stream_close_is_not_swallowed(self):
        for run in (pipelined_exchange, exchange, readiness_probe):
            with self.subTest(run=run.__name__):
                await self.check_cancel_during_close(run)

    async def test_ready_does_not_retry_io_error_after_external_cancel_or_total_deadline(self):
        for expires in (False, True):
            with self.subTest(total_deadline=expires):
                await self.check_cancel_during_close(
                    readiness_probe, ConnectionResetError("probe read failed"), expires
                )

    async def check_cancel_during_close(self, run, first_error=None, expires=False):
        peer = StalledClosePeer()
        if first_error is not None:
            peer.reply = lambda _: peer.set_exception(first_error)
        timeout, total = asyncio.timeout, asyncio.timeout(None)
        with patch("compare.asyncio.timeout", lambda delay: total if delay == 12 else timeout(delay)):
            task = asyncio.create_task(self.exchange(peer, [b"echo"], run=run))
            try:
                async with timeout(2):
                    await peer.closing.wait()
                    if expires:
                        total.reschedule(asyncio.get_running_loop().time())
                    else:
                        task.cancel("operator interrupted")
                    await asyncio.sleep(0)
                    if not expires:
                        task.cancel("operator interrupted again")
                        await asyncio.sleep(0)
                    self.assertFalse(task.done())
                    self.assertFalse(peer.close_waiter.done())
                    peer.close_waiter.set_result(None)
                    with self.assertRaises(TimeoutError if expires else asyncio.CancelledError) as caught:
                        await task
                if expires:
                    self.assertEqual(task.cancelling(), 0)
                    self.assertIs(caught.exception.__cause__.__cause__, first_error)
                elif first_error is not None:
                    self.assertIs(caught.exception.__cause__, first_error)
                else:
                    self.assertEqual(str(caught.exception), "operator interrupted")
                self.assertTrue(peer.close_confirmed)
            finally:
                if not peer.close_waiter.done():
                    peer.close_waiter.set_result(None)
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)


class RoundTests(unittest.IsolatedAsyncioTestCase):
    async def drive(self, peers, warmup_rounds=0):
        """Run compare's real round loop, substituting only its external resources."""
        before = asyncio.all_tasks()
        echo, output = Echo(), StringIO()
        connections = iter(peers)

        async def connect(*args, **kwargs):
            peer = next(connections)
            if isinstance(peer, BaseException):
                raise peer
            peer.exchange_task = asyncio.current_task()
            digest, reply = sha256(), peer.reply
            echo.streams.append(digest)

            def receive(block):
                echo.received += len(block)
                digest.update(block)
                reply(block)

            peer.reply = receive
            return peer, peer

        @contextmanager
        def running(*args):
            try:
                yield SimpleNamespace(poll=lambda: None)
            finally:
                # Check at teardown, not after the test loop has cancelled leftovers.
                self.assertEqual(asyncio.all_tasks() - before, set())

        with (
            patch("compare.ports", return_value=(1, 2)),
            patch("compare.tempfile.TemporaryDirectory", return_value=nullcontext(".")),
            patch("compare.tempfile.TemporaryFile", return_value=BytesIO()),
            patch("compare.commands", return_value=[["fake"]]),
            patch("compare.running", running),
            patch("compare.ready"),
            patch("compare.print_log_tail"),
            patch("compare.asyncio.open_connection", connect),
            redirect_stdout(output),
        ):
            async with asyncio.timeout(2):
                await compare("fake", {"fake": "fake"}, 0, echo, [[b"a", b"b"], [b"c", b"d"]],
                              warmup_rounds=warmup_rounds, measured_rounds=3, window=1)
        return output.getvalue()

    async def test_refused_connect_cancels_only_peers_at_barrier(self):
        peer, failure = MemoryPeer(), ConnectionRefusedError("refused")
        release = asyncio.Event()
        unrelated = asyncio.create_task(release.wait())
        try:
            with self.assertRaises(ConnectionRefusedError) as caught:
                await self.drive([peer, failure], warmup_rounds=1)
            self.assertIs(caught.exception, failure)
            self.assertFalse(unrelated.done())
            self.assertEqual(peer.sent, [])
            self.assertEqual(peer.events, ["close", "wait_closed"])
        finally:
            release.set()
            await unrelated

    async def test_bad_echo_cancels_blocked_reader_and_writer_even_if_close_stalls(self):
        bad, blocked = StalledClosePeer(), StalledClosePeer()
        bad.reply = lambda _: bad.feed_data(b"!")
        blocked.reply = lambda _: None
        with patch("compare.PIPELINE_CLOSE_TIMEOUT", 0), self.assertRaisesRegex(ValueError, "echo payload mismatch"):
            await self.drive([bad, blocked])
        self.assertEqual(blocked.sent, [b"c"])
        for peer in (bad, blocked):
            self.assertEqual(peer.events, ["close", "wait_closed", "abort"])

    async def test_short_read_is_not_replaced_by_close_error(self):
        bad, blocked = BrokenClosePeer(), MemoryPeer()
        failure = asyncio.IncompleteReadError(b"", 1)
        bad.reply = lambda _: bad.set_exception(failure)
        blocked.reply = lambda _: None
        with self.assertRaises(asyncio.IncompleteReadError) as caught:
            await self.drive([bad, blocked])
        self.assertIs(caught.exception, failure)
        self.assertEqual(blocked.events, ["close", "wait_closed"])

    async def test_last_echo_failure_waits_for_peer_already_closing(self):
        for expire in (False, True):
            with self.subTest(expire=expire):
                timeout = asyncio.timeout
                close_deadline, round_deadline = timeout(None), timeout(None)
                closing, bad = StalledClosePeer(), MemoryPeer()
                tail_sent = asyncio.Event()
                bad.reply = lambda block: tail_sent.set() if block == b"d" else bad.feed_data(block)
                first_close = True

                def limit(delay):
                    nonlocal first_close
                    if delay == 60:
                        return round_deadline
                    if delay == PIPELINE_CLOSE_TIMEOUT and first_close:
                        first_close = False
                        return close_deadline
                    return timeout(delay)

                with patch("compare.asyncio.timeout", limit):
                    driver = asyncio.create_task(self.drive([closing, bad]))
                    try:
                        async with timeout(2):
                            await closing.closing.wait()
                            await tail_sent.wait()
                            bad.feed_data(b"!")
                            while not closing.exchange_task.cancelling() and not driver.done():
                                await asyncio.sleep(0)
                            self.assertTrue(closing.exchange_task.cancelling())
                            if expire:
                                round_deadline.reschedule(asyncio.get_running_loop().time())
                                await asyncio.sleep(0)
                                self.assertTrue(round_deadline.expired())
                            else:
                                driver.cancel("operator interrupted during cleanup")
                                await asyncio.sleep(0)
                            self.assertFalse(driver.done())
                            self.assertFalse(closing.close_waiter.done())
                            if expire:
                                close_deadline.reschedule(asyncio.get_running_loop().time())
                            else:
                                closing.close_waiter.set_result(None)
                            with self.assertRaisesRegex(ValueError, "echo payload mismatch"):
                                await driver
                    finally:
                        if not closing.close_waiter.done():
                            closing.close_waiter.set_result(None)
                        if not driver.done():
                            driver.cancel()
                        await asyncio.gather(driver, return_exceptions=True)
                expected = [("fin", 2), ("read", 1), "close", "wait_closed"]
                self.assertEqual(closing.events, expected + (["abort"] if expire else []))
                self.assertEqual(closing.close_confirmed, not expire)

    async def test_caller_cancel_and_round_deadline_drain_stalled_streams(self):
        for expire in (False, True):
            with self.subTest(expire=expire):
                timeout, deadline = asyncio.timeout, asyncio.timeout(None)
                first, second = StalledClosePeer(), StalledClosePeer()

                def interrupt(_):
                    if expire:
                        deadline.reschedule(asyncio.get_running_loop().time())
                    else:
                        driver.cancel()

                first.reply = interrupt
                second.reply = lambda _: None
                with (
                    patch("compare.asyncio.timeout", lambda delay: deadline if delay == 60 else timeout(delay)),
                    patch("compare.PIPELINE_CLOSE_TIMEOUT", 0),
                    self.assertRaises(TimeoutError if expire else asyncio.CancelledError),
                ):
                    driver = asyncio.create_task(self.drive([first, second]))
                    await driver
                self.assertEqual(deadline.expired(), expire)
                for peer in (first, second):
                    self.assertEqual(peer.events, ["close", "wait_closed", "abort"])

    async def test_close_failure_after_verified_eof_fails_round(self):
        with self.assertRaisesRegex(ConnectionResetError, "close failed"):
            await self.drive([BrokenClosePeer(), MemoryPeer()])
        stalled = StalledClosePeer()
        with patch("compare.PIPELINE_CLOSE_TIMEOUT", 0), self.assertRaises(TimeoutError):
            await self.drive([stalled, MemoryPeer()])
        self.assertEqual(stalled.events, [("fin", 2), ("read", 1), "close", "wait_closed", "abort"])

    async def test_successful_rounds_still_verify_each_stream_and_report_stats(self):
        peers = [MemoryPeer() for _ in range(8)]
        output = await self.drive(peers, warmup_rounds=1)
        self.assertEqual(output.count("warmup verified_sent=4 B verified_echo=4 B"), 1)
        self.assertEqual(output.count("fake verified_sent=4 B verified_echo=4 B"), 3)
        self.assertIn("fake summary rounds=3 warmup_rounds=1 window=1 ", output)
        for peer in peers:
            self.assertEqual(peer.events, [("fin", 2), ("read", 1), "close", "wait_closed"])


if __name__ == "__main__":
    unittest.main()
