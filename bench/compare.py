"""Compare TCP forwarders inside scripts/test-loopback-netns.sh bench."""

import argparse
import asyncio
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import os
from pathlib import Path
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from time import perf_counter
from statistics import median

import idle_rss
from adapters import LO, PROGRAMS, TARGET, VERSION_FLAG, commands, forwarder_env

# Measured-workload shape: each client connection keeps up to this many
# chunks in flight (bounded window) instead of stop-and-wait request/reply,
# and every tool runs warmup rounds (excluded from the summary) followed by
# measured rounds whose median/min are reported.
PIPELINE_WINDOW = 8
PIPELINE_CLOSE_TIMEOUT = 1
WARMUP_ROUNDS = 1
MEASURED_ROUNDS = 3


def require_namespace():
    marker = os.environ.get("RELVO_TEST_NETNS")
    if not marker or marker != os.readlink("/proc/self/ns/net"):
        raise ValueError("matching RELVO_TEST_NETNS from the namespace launcher required")
    devices = Path("/proc/net/dev").read_text().splitlines()[2:]
    if [line.split(":")[0].strip() for line in devices] != ["lo"]:
        raise ValueError("loopback-only namespace required")


def ports():
    # Reserve both at once so the kernel gives front and control distinct ports.
    with socket.socket() as front, socket.socket() as control:
        for sock in (front, control):
            sock.bind((LO, 0))
        return front.getsockname()[1], control.getsockname()[1]


class Echo:
    def __init__(self):
        self.received = 0
        self.streams = []

    async def serve(self, reader, writer):
        digest = sha256()
        self.streams.append(digest)
        try:
            while block := await reader.read(65536):
                digest.update(block)
                self.received += len(block)
                writer.write(block)
                await writer.drain()
        except ConnectionError:
            pass  # A failed startup probe may disconnect early.
        finally:
            writer.close()


async def exchange(address, blocks, barrier=None):
    reader, writer = await asyncio.open_connection(*address, local_addr=(LO, 0))
    try:
        if barrier:
            await barrier.wait()
        for block in blocks:
            writer.write(block)
            await writer.drain()
            if await reader.readexactly(len(block)) != block:
                raise ValueError("echo payload mismatch")
        writer.write_eof()
        if await reader.read(1):
            raise ValueError("unexpected trailing echo bytes")
    except BaseException as error:
        await _close_pipeline(writer, first_error=error)
        raise
    else:
        # Do not let a failed or incomplete probe close reach the next phase.
        await _close_pipeline(writer)


async def _wait_for_cleanup(future):
    """Wait without cancelling cleanup, returning the first deferred cancellation."""
    cancellation = None
    while not future.done():
        try:
            await asyncio.wait((future,))
        except asyncio.CancelledError as error:
            if cancellation is None:
                cancellation = error
    return cancellation


async def _run_pipeline_tasks(*jobs):
    """Keep a round's streams (or one stream's workers) inside their owner's lifetime."""
    tasks = [asyncio.create_task(job) for job in jobs]
    group = asyncio.gather(*tasks)
    try:
        await asyncio.shield(group)
    except BaseException:
        # Only the owner cancels workers. A later cancellation must not interrupt
        # their cleanup or replace the first error already observed here.
        for task in tasks:
            if not task.done():
                task.cancel()
        # Retrieve the original gather's result too if its shield was cancelled.
        await _wait_for_cleanup(asyncio.gather(group, *tasks, return_exceptions=True))
        raise


async def _finish_pipeline_close(writer):
    writer.close()
    deadline = asyncio.timeout(PIPELINE_CLOSE_TIMEOUT)
    try:
        async with deadline:
            await writer.wait_closed()
    except TimeoutError as error:
        # close() may still be flushing buffered writes to a stalled peer.
        transport = getattr(writer, "transport", None)
        if deadline.expired() and transport is not None:
            try:
                transport.abort()
            except Exception as abort_error:
                error.add_note(f"pipeline abort failed: {abort_error!r}")
        raise


async def _close_pipeline(writer, first_error=None):
    # Cancelling StreamWriter.wait_closed() also cancels its protocol waiter,
    # not the transport. Own one close attempt with its own unchanged deadline.
    closing = asyncio.create_task(_finish_pipeline_close(writer))
    cancellation = await _wait_for_cleanup(closing)
    primary = first_error if first_error is not None else cancellation
    try:
        closing.result()
    except (Exception, asyncio.CancelledError) as close_error:
        if primary is None:
            raise
        primary.add_note(f"pipeline close failed: {close_error!r}")
    if first_error is None and cancellation is not None:
        raise cancellation


async def pipelined_exchange(address, blocks, barrier=None, window=PIPELINE_WINDOW):
    """Echo every block with up to ``window`` chunks in flight per connection.

    A writer task streams blocks while a separate reader task verifies each
    echo in order and releases one window slot per verified chunk, so the
    send side never queues more than ``window`` unverified chunks and never
    waits for each reply before sending the next chunk. The original
    exception (payload mismatch, EOF, timeout) is re-raised unchanged after
    both tasks are cancelled and drained.
    """
    if window < 1:
        raise ValueError("pipeline window must be at least 1")
    reader, writer = await asyncio.open_connection(*address, local_addr=(LO, 0))
    try:
        if barrier:
            await barrier.wait()
        in_flight = asyncio.Semaphore(window)

        async def feed():
            for block in blocks:
                await in_flight.acquire()
                writer.write(block)
                await writer.drain()

        async def verify():
            for block in blocks:
                if await reader.readexactly(len(block)) != block:
                    raise ValueError("echo payload mismatch")
                in_flight.release()

        await _run_pipeline_tasks(feed(), verify())
        # Some forwarders discard outstanding echoes on FIN. Half-close
        # only after the entire last window has been received and verified.
        writer.write_eof()
        if await reader.read(1):
            raise ValueError("unexpected trailing echo bytes")
    except BaseException as error:
        await _close_pipeline(writer, first_error=error)
        raise
    else:
        await _close_pipeline(writer)


def executables(tool, relvo_version):
    programs = {}
    for name in PROGRAMS[tool]:
        path = shutil.which(name)
        if not path:
            raise FileNotFoundError(f"requested executable missing from PATH: {name}")
        programs[name] = os.path.abspath(path)
        if name == "relvo" and relvo_version:
            version = relvo_version + " (operator supplied)"
        else:
            probe = subprocess.run([path, VERSION_FLAG.get(name, "--version")], check=True, env=forwarder_env(),
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3)
            version = probe.stdout.decode(errors="replace").strip()
            if not version:
                raise ValueError(f"{name} returned an empty version string")
        print(f"{name} version={version} executable={programs[name]}", flush=True)
    return programs


@contextmanager
def running(argv, directory, log):
    child = subprocess.Popen(argv, cwd=directory, start_new_session=True, env=forwarder_env(),
                             stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    try:
        yield child
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=2)


def check_alive(children):
    for child in children:
        if child.poll() is not None:
            raise ValueError(f"{child.args[0]} exited with status {child.returncode}")


def print_log_tail(log, limit=2048):
    # pread leaves the children's shared log offset undisturbed.
    trailer = os.pread(log.fileno(), limit, max(0, os.fstat(log.fileno()).st_size - limit))
    if trailer:
        print(trailer.decode(errors="replace"), file=sys.stderr)


# The ready() probe establishes only "process up and answering": test
# doubles relay this first connection unfaulted and activate injected
# faults for measured rounds (bench/test_compare.py phase flag), so a
# faulting forwarder fails per-round, not as a ready() TimeoutError. A
# process that never listens still surfaces TimeoutError here.
async def ready(children, front):
    task = asyncio.current_task()
    cancelling = task.cancelling()
    async with asyncio.timeout(12):
        while True:
            check_alive(children)
            try:
                # Keep the probe and its close in this task across repeated cancellation.
                async with asyncio.timeout(1):
                    await exchange((LO, front), (b"bench-ready",))
                return
            except (OSError, asyncio.IncompleteReadError) as error:
                # An earlier I/O error can win over cancellation while closing.
                # Stop before retry; the outer deadline converts its own cancellation.
                if task.cancelling() > cancelling:
                    raise asyncio.CancelledError from error
                await asyncio.sleep(0.05)


async def compare(tool, programs, backend, echo, workload, warmup_rounds=WARMUP_ROUNDS,
                  measured_rounds=MEASURED_ROUNDS, window=PIPELINE_WINDOW):
    front, control = ports()
    with tempfile.TemporaryDirectory(prefix="relvo-bench-") as tmp, ExitStack() as stack:
        directory = Path(tmp)
        log = stack.enter_context(tempfile.TemporaryFile())
        children = []
        try:
            for name, *args in commands(tool, directory, front, control, backend):
                children.append(stack.enter_context(running([programs[name], *args], directory, log)))
            await ready(children, front)
            size = sum(len(block) for blocks in workload for block in blocks)
            expected = sorted(sha256(b"".join(blocks)).digest() for blocks in workload)

            async def one_round():
                before = echo.received
                first_stream = len(echo.streams)
                barrier = asyncio.Barrier(len(workload))
                start = perf_counter()
                async with asyncio.timeout(60):
                    await _run_pipeline_tasks(*(
                        pipelined_exchange((LO, front), blocks, barrier, window=window)
                        for blocks in workload))
                elapsed = perf_counter() - start
                check_alive(children)
                if echo.received - before != size:
                    raise ValueError(f"owned backend received {echo.received - before} B, expected {size} B")
                if sorted(d.digest() for d in echo.streams[first_stream:]) != expected:
                    raise ValueError("owned backend stream payload mismatch")
                return elapsed

            for _ in range(warmup_rounds):
                elapsed = await one_round()
                print(f"{tool} warmup verified_sent={size} B verified_echo={size} B elapsed={elapsed:.6f} s "
                      f"round_trip_payload_rate={2 * size / 2**20 / elapsed:.3f} MiB/s", flush=True)
            rates, elapsed_list = [], []
            for round_index in range(1, measured_rounds + 1):
                elapsed = await one_round()
                rate = 2 * size / 2**20 / elapsed
                rates.append(rate)
                elapsed_list.append(elapsed)
                print(f"{tool} verified_sent={size} B verified_echo={size} B elapsed={elapsed:.6f} s "
                      f"round_trip_payload_rate={rate:.3f} MiB/s round={round_index}/{measured_rounds}", flush=True)
            print(f"{tool} summary rounds={measured_rounds} warmup_rounds={warmup_rounds} window={window} "
                  f"median_round_trip_payload_rate={median(rates):.3f} MiB/s "
                  f"min_round_trip_payload_rate={min(rates):.3f} MiB/s "
                  f"median_elapsed={median(elapsed_list):.6f} s min_elapsed={min(elapsed_list):.6f} s", flush=True)
        except Exception:
            print_log_tail(log)
            raise


async def main(args):
    require_namespace()
    task = asyncio.current_task()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, task.cancel)
    echo = Echo()
    async with await asyncio.start_server(echo.serve, LO, 0) as server:
        backend = server.sockets[0].getsockname()[1]
        challenge = os.urandom(32)
        try:
            async with asyncio.timeout(2):
                await exchange((TARGET, backend), (challenge,))
        except (OSError, asyncio.IncompleteReadError) as exc:
            raise ValueError(f"fixture route to {TARGET}:{backend} failed: {exc}") from exc
        if echo.received != len(challenge):
            raise ValueError("fixture route did not reach the owned loopback backend")
        if args.idle_rss:
            executable = executables("relvo", None)["relvo"]
            front, control = ports()
            with tempfile.TemporaryDirectory(prefix="relvo-idle-") as tmp, tempfile.TemporaryFile() as log:
                directory = Path(tmp)
                (argv,) = commands("relvo", directory, front, control, backend)
                with running([executable, "--low-memory", *argv[1:]], directory, log) as child:
                    try:
                        samples = await idle_rss.measure(child, log)
                    except Exception:
                        print_log_tail(log)
                        raise
            idle_rss.report(samples)
            return

        tools = args.tool or list(PROGRAMS)
        streams, exchanges, size = (2, 2, 1024) if args.smoke else (8, 64, 65536)
        rng = random.Random(1)
        workload = [[b"bench " + rng.randbytes(size - 6) for _ in range(exchanges)] for _ in range(streams)]
        print(f"concurrency={streams} exchanges/stream={exchanges} bytes/exchange={size} B "
              f"warmup_rounds={args.warmup_rounds} measured_rounds={args.measured_rounds} "
              f"pipeline_window={args.window}", flush=True)
        programs = {tool: executables(tool, args.relvo_version) for tool in tools}
        for tool in tools:
            try:
                await compare(tool, programs[tool], backend, echo, workload,
                              warmup_rounds=args.warmup_rounds, measured_rounds=args.measured_rounds,
                              window=args.window)
            except (OSError, ValueError, asyncio.IncompleteReadError) as exc:
                raise ValueError(f"{tool}: {type(exc).__name__} {exc}") from exc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", choices=PROGRAMS, action="append", help="repeat to select tools (default: all)")
    parser.add_argument("--smoke", action="store_true", help="use the small two-stream fixture")
    parser.add_argument("--relvo-version", help="exact build label for a relvo without --version")
    parser.add_argument("--warmup-rounds", type=int, default=WARMUP_ROUNDS,
                        help="warmup rounds before measurement, excluded from the summary (default: 1)")
    parser.add_argument("--measured-rounds", type=int, default=MEASURED_ROUNDS,
                        help="measured rounds per tool, at least 3 (default: 3)")
    parser.add_argument("--window", type=int, default=PIPELINE_WINDOW,
                        help="max in-flight chunks per connection (default: 8)")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--self-test", action="store_true", help="exercise the driver with test doubles")
    modes.add_argument("--idle-rss", action="store_true", help="measure idle RSS of Relvo with --low-memory")
    args = parser.parse_args()
    if (args.self_test or args.idle_rss) and (args.tool or args.relvo_version is not None or args.smoke):
        parser.error("--self-test and --idle-rss each run a fixed scenario without comparison options")
    if args.warmup_rounds < 0 or args.measured_rounds < 3 or args.window < 1:
        parser.error("--warmup-rounds must be >= 0, --measured-rounds >= 3 and --window >= 1")
    try:
        if args.self_test:
            from test_compare import smoke
            smoke()
        else:
            asyncio.run(main(args))
    except asyncio.CancelledError:
        sys.exit("benchmark interrupted")
    except (OSError, ValueError, subprocess.SubprocessError, asyncio.IncompleteReadError) as exc:
        sys.exit(f"benchmark failed: {type(exc).__name__} {exc}")
