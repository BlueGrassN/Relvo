#!/usr/bin/env python3
"""Time real HTTPS route PATCH through committed, authenticated Agent ACK on private loopback."""
import argparse
import contextlib
import hashlib
import importlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from uuid import UUID

MS = 1_000_000
TARGET_NS = 50 * MS
TIMEOUT_NS = 5000 * MS
MAX_APPEND = 64 * 1024  # One small direct rule plus egress policy.


class InvalidSample(Exception):
    """Only fixed diagnostic codes are safe to copy into the report."""


def require(condition, reason):
    if not condition:
        raise InvalidSample(reason)


def status(db, route, node):
    # The authenticated hub writes this row only after validating route membership.
    # SeaORM stores both UUID keys as 16-byte blobs in SQLite.
    row = db.execute(
        """SELECT n.config_version, s.applied_version, s.state, s.last_error
           FROM route_node_status s JOIN node n ON n.id = s.node_id
           WHERE s.route_id = ? AND s.node_id = ?""",
        (UUID(route).bytes, UUID(node).bytes),
    ).fetchone()
    require(row is not None, "missing_route_or_agent")
    current, applied, state, error = row
    require(state in ("pending", "synced") and error == "", "agent_error")
    return current, applied, state


def wait_ack(read_status, previous, start):
    while True:
        current, applied, state = read_status()
        elapsed = time.monotonic_ns() - start
        require(elapsed < TIMEOUT_NS, "ack_timeout")
        require(current == previous + 1, "unexpected_config_version")
        # A route PATCH retains the old synced row until the new ACK commits.
        if state == "synced" and applied == current:
            return elapsed
        require(applied == previous or (state == "pending" and applied in (0, current)),
                "unexpected_applied_version")
        time.sleep(.001)


def fields(data):
    """Read varints and length-delimited fields from the agent's verified WAL messages."""
    require(isinstance(data, bytes), "invalid_message")
    pos = 0

    def varint():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            require(pos < len(data), "truncated_varint")
            byte = data[pos]
            pos += 1
            require(shift < 63 or byte <= 1, "varint_overflow")
            value |= (byte & 127) << shift
            if byte < 128:
                return value

    result = {}
    while pos < len(data):
        tag = varint()
        number, wire = tag >> 3, tag & 7
        require(number > 0 and wire in (0, 2), "unexpected_wire_tag")
        value = varint()
        if wire == 2:
            end = pos + value
            require(end <= len(data), "truncated_field")
            value = data[pos:end]
            pos = end
        result.setdefault(number, []).append(value)
    return result


def check_delta(append, previous, route):
    # snapshot/store.rs records a length, kind + prost bytes, and 16 hash bytes.
    # An incomplete append can still be in progress after the status commits.
    if len(append) < 4:
        return False
    size = int.from_bytes(append[:4], "big")
    require(1 < size <= MAX_APPEND - 20, "invalid_frame_size")
    if len(append) < size + 20:
        return False
    require(len(append) == size + 20, "extra_wal_data")
    body = append[4:-16]
    require(hashlib.sha256(body).digest()[:16] == append[-16:], "wal_checksum")
    require(body[0] == 2, "expected_delta")
    # SignedDeltaBatch and RuleDeltaOp in control.proto / rule.proto.
    # The real agent verifies signatures before persisting either message kind.
    batch = fields(body[1:])
    require(batch.get(2) == [previous] and batch.get(3) == [previous + 1], "wrong_delta_version")
    for field, width in ((5, 32), (6, 64)):
        values = batch.get(field, [])
        require(len(values) == 1 and isinstance(values[0], bytes) and len(values[0]) == width,
                "invalid_signed_delta")
    ops = [fields(op) for op in batch.get(4, [])]
    require(any(fields(rule).get(1) == [route.encode()] for op in ops for rule in op.get(3, [])),
            "missing_route_upsert")
    return True


def wait_delta(path, before, previous, route):
    end = time.monotonic_ns() + TIMEOUT_NS
    while time.monotonic_ns() < end:
        with path.open("rb") as stream:
            # A FullSnapshot atomically replaces this file.
            require(os.fstat(stream.fileno()).st_ino == before.st_ino, "wal_replaced")
            stream.seek(before.st_size)
            if check_delta(stream.read(MAX_APPEND + 1), previous, route):
                return
        time.sleep(.001)
    raise InvalidSample("missing_delta")


def exercise(harness, fixture, db, second, report):
    node = fixture.setup_node("bench")
    fixture.ingress = fixture.group("entries", "ingress", [node])
    route = fixture.make_route([], node)
    fixture.verify(route, node, [])
    wal = node["state"] / "snapshot.wal"

    def read_status():
        harness.process_alive(node["process"], "agent")
        harness.process_alive(fixture.panel_process, "panel")
        return status(db, route, node["id"])

    previous, applied, state = read_status()
    require(previous == applied > 0 and state == "synced", "incomplete_baseline")

    def change(index):
        nonlocal previous
        echo = (second, fixture.echo)[index % 2]
        body = {"targets": [{"host": harness.TARGET, "port": echo.port, "allow_private_lan": True}]}
        require(read_status() == (previous, previous, "synced"), "baseline_changed")
        before = wal.stat()
        start = time.monotonic_ns()
        updated = fixture.api.call("PATCH", f"/routes/{route}", body)
        require(updated["id"] == route and updated["pinned_ingress_node_id"] == node["id"]
                and [t["port"] for t in updated["targets"]] == [echo.port], "wrong_update")
        elapsed = wait_ack(read_status, previous, start)
        # Neither asynchronous persistence nor the data challenge extends the timer.
        wait_delta(wal, before, previous, route)
        require(echo.probe(fixture.user_port), "wrong_target")
        previous += 1
        return elapsed

    return collect(report, change)


def collect(report, change):
    samples = []
    for i in range(report["warmups"] + report["requested"]):
        warmup = i < report["warmups"]
        report["phase"] = "warmup" if warmup else "measurement"
        duration = change(i)
        if warmup:
            report["warmed"] += 1
        else:
            samples.append(duration)
            report["completed"] += 1
    report["phase"] = "cleanup"
    return samples


def summarize(samples):
    ordered = sorted(samples)
    require(len(ordered) >= 50 and ordered[0] > 0, "invalid_samples")
    p95 = ordered[(95 * len(ordered) - 1) // 100]
    return dict(p50_ms=ordered[(len(ordered) - 1) // 2] / MS, p95_ms=p95 / MS,
                max_ms=ordered[-1] / MS, target_met=p95 < TARGET_NS,
                samples_ms=[n / MS for n in samples])


def benchmark(opts, report):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    harness = importlib.import_module("test-signed-tunnel")
    harness.configure_loopback(opts.parent_netns_fd)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="relvo-delta-ack-") as folder:
        root = Path(folder)
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(sys.stderr))
            fixture = stack.enter_context(contextlib.closing(harness.Fixture(opts, root)))
            fixture.panel()
            uri = (root / "panel.db").as_uri() + "?mode=ro"
            db = stack.enter_context(contextlib.closing(sqlite3.connect(uri, uri=True, timeout=.1)))
            second = stack.enter_context(contextlib.closing(harness.Echo()))
            return exercise(harness, fixture, db, second, report)


def run(opts):
    report = dict(phase="setup", warmups=opts.warmups, warmed=0, requested=opts.samples,
                  completed=0, failures=0, target_exclusive_ms=TARGET_NS / MS)
    try:
        samples = benchmark(opts, report)
        require(report["warmed"] == opts.warmups and report["completed"] == len(samples) == opts.samples,
                "incomplete_run")
        report.update(summarize(samples), phase="complete")
    except Exception as exc:
        # Never echo API responses, operator secrets, credentials or raw process logs.
        report.update(failures=1, error=str(exc) if isinstance(exc, InvalidSample) else type(exc).__name__)
        print(json.dumps(report))
        return 1
    print(json.dumps(report))
    return 2 if opts.enforce_target and not report["target_met"] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=50)
    parser.add_argument("--warmups", type=int, default=5)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--enforce-target", action="store_true", default=True,
                      help="exit 2 unless P95 < 50 ms (default)")
    mode.add_argument("--report-only", action="store_false", dest="enforce_target",
                      help="report a target miss without failing a complete measurement")
    parser.add_argument("--parent-netns-fd", type=int, help=argparse.SUPPRESS)
    opts = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled for the signed tunnel fixture")
    if not 50 <= opts.samples <= 1000 or not 1 <= opts.warmups <= 100:
        parser.error("require 50..1000 samples and 1..100 warmups")
    opts.panel, opts.agent = opts.panel.resolve(), opts.agent.resolve()
    if not all(path.is_file() and os.access(path, os.X_OK) for path in (opts.panel, opts.agent)):
        parser.error("panel and agent executables required")
    if opts.parent_netns_fd is None:
        fd = os.open("/proc/self/ns/net", os.O_RDONLY)
        os.set_inheritable(fd, True)
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--",
                              sys.executable, "-B", str(Path(__file__).resolve()), *sys.argv[1:],
                              "--parent-netns-fd", str(fd)])
    return run(opts)


if __name__ == "__main__":
    raise SystemExit(main())
