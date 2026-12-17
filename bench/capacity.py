"""Native CLI measurements. Enter via scripts/test-capacity.sh on Linux."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import UUID

import capacity_iperf
import capacity_scale
from idle_rss import ReadyScanner, require_live, static_elf_sha256


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}, allow_nan=False), flush=True)


def check_namespace():
    actual = os.readlink("/proc/self/ns/net")
    if os.getpid() != 1 or actual != os.environ.get("RELVO_TEST_NETNS"):
        raise ValueError("use scripts/test-capacity.sh to create a private namespace")
    if socket.if_nameindex() != [(1, "lo")]:
        raise ValueError("expected only the private loopback device")


def configuration(fronts, targets, protocol, workers=None):
    lines = [f'local_node = "{UUID(int=1)}"']
    if workers is not None:
        lines.append(f"udp_workers = {workers}")
    for index, port in enumerate(fronts):
        lines.extend([
            '[[rules]]',
            f'id = "{UUID(int=index + 2)}"',
            f'listen = "127.0.0.1:{port}"',
            'target_host = "198.18.0.1"',
            f'target_port = {targets[index % len(targets)]}',
            'allow_private_lan = true',
            f'protocol = "{protocol}"',
        ])
    return ("\n".join(lines) + "\n").encode()


def wait_ready(child, log, binary):
    scanner = ReadyScanner()
    end = monotonic() + 60
    with log.open("rb") as reader:
        while monotonic() < end:
            require_live(child)
            if scanner.feed(reader.read(65536)):
                if not Path(f"/proc/{child.pid}/exe").samefile(binary):
                    raise ValueError("unexpected CLI executable")
                return
            sleep(0.01)
    raise TimeoutError("CLI startup exceeded 60 seconds")


@contextmanager
def relay(binary, fronts, targets, protocol, workers=None):
    config = configuration(fronts, targets, protocol, workers)
    with TemporaryDirectory(prefix="relvo-scale-") as directory:
        cfg = Path(directory, "rules.toml")
        cfg.write_bytes(config)
        log = Path(directory, "relvo.log")
        start = monotonic()
        with log.open("wb") as output:
            # A raised generator limit must not mask failure to raise the
            # binary's own limit from an ordinary login shell's soft limit.
            old = resource.getrlimit(resource.RLIMIT_NOFILE)
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (min(4096, old[0]), old[1]))
                child = subprocess.Popen(
                    [binary, "--config", cfg], stdin=subprocess.DEVNULL,
                    stdout=output, stderr=subprocess.STDOUT,
                    env={**os.environ, "RUST_LOG": "info"},
                )
            finally:
                resource.setrlimit(resource.RLIMIT_NOFILE, old)
            try:
                wait_ready(child, log, binary)
                if protocol == "tcp":
                    emit("ready", rules=len(fronts), bytes=len(config),
                         config_sha256=sha256(config).hexdigest(),
                         startup_s=round(monotonic() - start, 4))
                yield child
                require_live(child)
                child.terminate()
                if child.wait(timeout=10) != 0:
                    raise RuntimeError("nonzero CLI exit")
                with log.open("rb") as stream:
                    if b"shutdown timed out" in stream.read(1 << 20):
                        raise RuntimeError("CLI failed to drain")
            except BaseException:
                with log.open("rb") as stream:
                    stream.seek(max(0, log.stat().st_size - 2048))
                    print(stream.read(2048).decode(errors="replace"), file=sys.stderr)
                raise
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)


def interrupted(signum, _frame):
    raise InterruptedError(f"received signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["smoke", "scale", "throughput", "udp-queues", "all"])
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--hold-seconds", type=int, choices=range(120, 301, 10), default=0,
                        metavar="120..300", help="sustain scale traffic in 10-second periods")
    args = parser.parse_args()
    if args.hold_seconds and args.stage not in ("scale", "all"):
        parser.error("--hold-seconds requires scale or all")
    check_namespace()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
        signal.signal(sig, interrupted)
    signal.alarm(900)
    binary = args.binary.resolve(strict=True)
    digest, arch = static_elf_sha256(binary)
    emit("host", stage=args.stage, binary=str(binary), sha256=digest,
         arch=arch, kernel=platform.release(), cpus=len(os.sched_getaffinity(0)),
         nofile=resource.getrlimit(resource.RLIMIT_NOFILE), python=platform.python_version())
    if args.stage in ("smoke", "scale", "all"):
        capacity_scale.run(binary, relay, emit, smoke=args.stage == "smoke",
                           hold_seconds=args.hold_seconds)
    if args.stage in ("smoke", "throughput", "udp-queues", "all"):
        iperf = shutil.which("iperf3")
        if not iperf:
            raise FileNotFoundError("iperf3 is required")
        capacity_iperf.run(iperf, binary, relay, emit, smoke=args.stage == "smoke",
                           probe=args.stage == "udp-queues")
    if static_elf_sha256(binary)[0] != digest:
        raise ValueError("CLI changed during measurement")
    emit("complete", stage=args.stage)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"capacity failed: {error}")
