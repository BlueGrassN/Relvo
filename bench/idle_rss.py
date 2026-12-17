"""Measure an idle Relvo CLI launched by the namespace benchmark driver."""

import asyncio
from hashlib import file_digest
import os
from pathlib import Path
import re
import struct


WARMUP_SECONDS = 2
INTERVAL_SECONDS = 0.25
SAMPLE_COUNT = 5
LIMIT_BYTES = 15_000_000
# ELF e_machine values (ELF64 little-endian) for the supported static targets.
ELF_MACHINES = {62: "x86-64", 183: "aarch64"}


def elf_arch_name(machine):
    try:
        return ELF_MACHINES[machine]
    except KeyError:
        raise ValueError("expected an x86-64 or aarch64 ELF executable") from None


class ReadyScanner:
    """Match an LF-terminated ``ready`` line across log reads.

    Keep only a possible prefix of the marker. None means the current line
    cannot match until the next LF starts a new line.
    """

    def __init__(self):
        self._pending = b""
        self.ready = False

    def feed(self, chunk):
        if self.ready:
            return True

        marker = b"ready"
        if self._pending is not None:
            remaining = marker[len(self._pending):]
            if chunk.startswith(remaining + b"\n"):
                self.ready = True
                return True
            if remaining.startswith(chunk):
                self._pending += chunk
                return False

        if b"\n" + marker + b"\n" in chunk:
            self.ready = True
            return True

        start = chunk.rfind(b"\n") + 1
        self._pending = None
        if start and len(chunk) - start <= len(marker):
            tail = chunk[start:]
            if marker.startswith(tail):
                self._pending = tail
        return False


def positive_kb(text, field):
    rows = [line for line in text.splitlines() if line.startswith(field + ":")]
    if len(rows) == 1:
        match = re.fullmatch(re.escape(field) + r":[ \t]+([0-9]+)[ \t]+kB[ \t]*", rows[0])
        if match and (value := int(match[1])) > 0:
            return value
    raise ValueError(f"expected exactly one positive {field} value in procfs kB")


def assess(samples):
    if len(samples) < SAMPLE_COUNT or any(type(value) is not int or value <= 0 for value in samples):
        raise ValueError(f"expected at least {SAMPLE_COUNT} positive integer RSS samples")
    peak = max(samples) * 1024
    return peak, peak <= LIMIT_BYTES


def static_elf_sha256(path):
    # Accept ET_EXEC and static PIE. Both must have loadable segments, no
    # program interpreter (PT_INTERP), and no shared dependencies (DT_NEEDED).
    # Returns (sha256 hex digest, architecture label).
    with path.open("rb") as binary:
        header = binary.read(64)
        if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
            raise ValueError("expected a little-endian 64-bit ELF executable")
        kind, machine = struct.unpack_from("<HH", header, 16)
        phoff, = struct.unpack_from("<Q", header, 32)
        size, count = struct.unpack_from("<HH", header, 54)
        arch = elf_arch_name(machine)
        if kind not in (2, 3) or size != 56:
            raise ValueError("expected an x86-64 or aarch64 ELF executable")
        binary.seek(phoff)
        segments = list(struct.iter_unpack("<IIQQQQQQ", binary.read(size * count)))
        if len(segments) != count or not any(segment[0] == 1 for segment in segments):
            raise ValueError("missing ELF load segment")
        for tag, _, offset, _, _, length, _, _ in segments:
            if tag == 3:
                raise ValueError("ELF has a program interpreter")
            if tag == 2:
                binary.seek(offset)
                for entry, _ in struct.iter_unpack("<qQ", binary.read(length)):
                    if entry == 0:
                        break
                    if entry == 1:
                        raise ValueError("ELF requires a shared library")
        binary.seek(0)
        return file_digest(binary, "sha256").hexdigest(), arch


def require_live(child):
    if (status := child.poll()) is not None:
        raise ValueError(f"Relvo PID {child.pid} exited early with status {status}")


async def measure(child, log):
    proc = Path("/proc", str(child.pid))
    executable = Path(child.args[0]).resolve(strict=True)

    def check_executable():
        require_live(child)
        if not (proc / "exe").samefile(executable):
            raise ValueError(f"PID {child.pid} is not running {executable}")

    check_executable()
    digest, arch = static_elf_sha256(proc / "exe")
    mem_total = positive_kb(Path("/proc/meminfo").read_text(), "MemTotal")
    print(f"executable={executable} sha256={digest} elf={arch}-static pid={child.pid} "
          f"forced_low_memory=true host_MemTotal={mem_total} kB", flush=True)

    # The CLI writes this complete line after applying its rules and checking
    # the listener. Reading the child's private log opens no data connection.
    # Scan incrementally from a growing offset so a large log (well past the
    # first 64 KiB) cannot hide the ready line.
    scanner = ReadyScanner()
    offset = 0
    async with asyncio.timeout(12) as timeout:
        deadline = timeout.when()
        now = asyncio.get_running_loop().time
        # A sleep(0) continuation can run before the timeout callback.
        while True:
            require_live(child)
            if now() >= deadline:
                raise TimeoutError
            chunk = os.pread(log.fileno(), 65536, offset)
            offset += len(chunk)
            if scanner.feed(chunk):
                if now() >= deadline:
                    raise TimeoutError
                break
            # Yield between reads; back off only when the log has no new data.
            await asyncio.sleep(0 if chunk else 0.05)
    source = proc / "smaps_rollup"
    print(f"source={source} field=Rss warmup={WARMUP_SECONDS} s "
          f"interval={INTERVAL_SECONDS} s samples={SAMPLE_COUNT}", flush=True)
    await asyncio.sleep(WARMUP_SECONDS)
    samples = []
    for index in range(SAMPLE_COUNT):
        if index:
            await asyncio.sleep(INTERVAL_SECONDS)
        check_executable()
        samples.append(positive_kb(source.read_text(), "Rss"))
        check_executable()
    return samples


def report(samples):
    peak, passed = assess(samples)
    print(f"rss_samples={samples} kB peak={peak} B limit={LIMIT_BYTES} B "
          f"result={'PASS' if passed else 'FAIL'}", flush=True)
    if not passed:
        raise ValueError("idle RSS exceeds the limit")
