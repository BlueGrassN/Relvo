"""Run with python3 -m unittest discover -s bench -p test_idle_rss.py."""

import asyncio
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from idle_rss import ReadyScanner, assess, elf_arch_name, measure, positive_kb, static_elf_sha256


class IdleRssTests(unittest.TestCase):
    def test_proc_kb(self):
        text = "00400000-7ffd0000 ---p 00000000 00:00 0 [rollup]\nRss:    123 kB\nPss:    100 kB\n"
        self.assertEqual(positive_kb(text, "Rss"), 123)
        self.assertEqual(positive_kb("MemTotal:  999 kB\n", "MemTotal"), 999)

    def test_invalid_proc_kb(self):
        for row in ("Pss: 1 kB", "Rss: 0 kB", "Rss: -1 kB", "Rss: 1", "Rss: 1 KiB",
                    "Rss: 1.5 kB", "Rss: 1 MB", "Rss: 1 kB extra", "Rss: 1 kB\nRss: 2 kB"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                positive_kb(row, "Rss")

    def test_peak_at_decimal_limit(self):
        self.assertEqual(assess([1, 1, 14648, 1, 1]), (14_999_552, True))
        self.assertEqual(assess([1, 14649, 1, 1, 1]), (15_000_576, False))

    def test_incomplete_or_invalid_samples(self):
        for samples in ([], [1] * 4, [0] + [1] * 4, [1] * 4 + [-1]):
            with self.subTest(samples=samples), self.assertRaises(ValueError):
                assess(samples)

    def test_early_exit(self):
        with subprocess.Popen([sys.executable, "-c", "pass"]) as child:
            child.wait(timeout=3)
            with self.assertRaisesRegex(ValueError, "exited early with status 0"):
                asyncio.run(measure(child, None))

    @staticmethod
    def _minimal_static_elf(machine):
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", header, 16, 2, machine)
        struct.pack_into("<Q", header, 32, 64)
        struct.pack_into("<HH", header, 54, 56, 1)
        segment = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0, 0, 0)
        return bytes(header) + segment

    def test_static_elf_architectures(self):
        for machine, arch in ((62, "x86-64"), (183, "aarch64")):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp, "relvo")
                path.write_bytes(self._minimal_static_elf(machine))
                digest, detected = static_elf_sha256(path)
                self.assertEqual(detected, arch)
                self.assertEqual(len(digest), 64)
        self.assertEqual(elf_arch_name(183), "aarch64")
        with self.assertRaises(ValueError):
            elf_arch_name(40)

    def test_static_elf_rejects_unsupported_machine(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "relvo")
            path.write_bytes(self._minimal_static_elf(40))
            with self.assertRaisesRegex(ValueError, "x86-64 or aarch64"):
                static_elf_sha256(path)

    def test_ready_scanner_requires_complete_exact_line(self):
        scanner = ReadyScanner()
        self.assertFalse(scanner.feed(b"already\n"))
        self.assertFalse(scanner.feed(b"ready"))
        self.assertFalse(scanner.feed(b"noise\nrea"))
        self.assertTrue(scanner.feed(b"dy\n"))

    def test_ready_scanner_finds_ready_beyond_first_64kib(self):
        with tempfile.TemporaryFile() as log:
            log.write(b"x" * 200_000 + b"\nready\n")
            log.flush()
            scanner = ReadyScanner()
            offset = 0
            found = False
            while not found:
                chunk = os.pread(log.fileno(), 65536, offset)
                if not chunk:
                    break
                offset += len(chunk)
                found = scanner.feed(chunk)
            self.assertTrue(found)
            self.assertGreater(offset, 65536)

    def test_ready_scanner_rejects_non_exact_lines_at_any_split(self):
        for line in (b"already\n", b" ready\n", b"ready \n", b"ready\r\n", b"READY\n"):
            for split in range(len(line) + 1):
                with self.subTest(line=line, split=split):
                    scanner = ReadyScanner()
                    self.assertFalse(scanner.feed(line[:split]))
                    self.assertFalse(scanner.feed(line[split:]))
                    self.assertFalse(scanner.feed(b"ready"))
                    self.assertFalse(scanner.feed(b""))
                    self.assertTrue(scanner.feed(b"\nnoise"))
        self.assertTrue(ReadyScanner().feed(b"noise\nready\nnoise"))

    def test_ready_scanner_keeps_only_a_bounded_candidate(self):
        scanner = ReadyScanner()
        block = b"x" * 65536
        for _ in range(32):
            self.assertFalse(scanner.feed(block))
            self.assertLessEqual(len(scanner._pending or b""), len(b"ready"))
        self.assertFalse(scanner.feed(b"ready\nrea"))
        self.assertFalse(scanner.feed(b"dy"))
        self.assertTrue(scanner.feed(b"\n"))

    def _measure_in_memory(self, pread, sleep, now):
        path = MagicMock()
        path.return_value.resolve.return_value = "/relvo"
        path.return_value.read_text.return_value = "MemTotal: 999 kB\n"
        path.return_value.__truediv__.side_effect = {
            "exe": Mock(samefile=Mock(return_value=True)),
            "smaps_rollup": Mock(read_text=Mock(side_effect=[f"Rss: {n} kB\n" for n in range(101, 106)])),
        }.__getitem__
        child = Mock(pid=123, args=["/relvo"], poll=Mock(return_value=None))
        log = Mock(fileno=Mock(return_value=17))
        timeout = MagicMock()
        timeout.__aenter__.return_value = Mock(when=lambda: 12)
        with (
            patch("idle_rss.Path", new=path),
            patch("idle_rss.static_elf_sha256", return_value=("a" * 64, "x86-64")),
            patch("idle_rss.print", create=True),
            patch("idle_rss.os", pread=pread),
            patch("idle_rss.asyncio", sleep=sleep, timeout=Mock(return_value=timeout)) as timing,
        ):
            timing.get_running_loop.return_value.time = now
            try:
                return asyncio.run(measure(child, log))
            finally:
                timing.timeout.assert_called_once_with(12)

    def test_measure_drains_ready_backlog_with_cooperative_yields(self):
        block = b"x" * 65536
        chunks = [block] * 256 + [b"\nre", b"", b"ady", b"\n"]
        reads = []
        yielded = []
        delays = []
        offset = elapsed_ms = 0

        def pread(fd, size, start):
            nonlocal offset
            self.assertEqual((fd, size, start), (17, 65536, offset))
            self.assertEqual(len(yielded), len(reads), "must let the event loop run between reads")
            chunk = chunks[len(reads)]
            reads.append(start)
            offset += len(chunk)
            asyncio.get_running_loop().call_soon(yielded.append, start)
            return chunk

        async def sleep(delay):
            nonlocal elapsed_ms
            delays.append(delay)
            elapsed_ms += round(delay * 1000)
            await asyncio.sleep(0)

        samples = self._measure_in_memory(pread, sleep, lambda: elapsed_ms / 1000)
        self.assertEqual(samples, [101, 102, 103, 104, 105])
        self.assertEqual(len(reads), len(chunks))
        self.assertEqual(delays, [0] * 257 + [0.05, 0, 2] + [0.25] * 4)

    def test_measure_rejects_ready_at_or_after_deadline(self):
        # The mock timeout callback never runs, so the deadline must also
        # be enforced when resuming a yield and after a synchronous read.
        for deadline_during_read in (False, True):
            with self.subTest(deadline_during_read=deadline_during_read):
                now = 11.9
                reads = 0

                def pread(fd, size, offset):
                    nonlocal now, reads
                    reads += 1
                    if deadline_during_read:
                        now = 12
                    return b"ready\n" if deadline_during_read or reads > 1 else b"\n"

                async def sleep(delay):
                    nonlocal now
                    self.assertEqual(delay, 0)
                    now = 12.1

                with self.assertRaises(TimeoutError):
                    self._measure_in_memory(pread, sleep, lambda: now)
                self.assertEqual(reads, 1)

    def test_wrapper_pid_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrapper = Path(tmp, "relvo")
            wrapper.write_text("#!/bin/sh\nexec sleep 30\n")
            wrapper.chmod(0o700)
            with subprocess.Popen([wrapper]) as child:
                try:
                    with self.assertRaisesRegex(ValueError, "is not running"):
                        asyncio.run(measure(child, None))
                finally:
                    child.kill()
                    child.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
