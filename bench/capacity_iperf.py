"""Compare paired iperf3 receiver reports for direct and CLI-forwarded traffic."""

from contextlib import contextmanager
from hashlib import file_digest
import json
import math
import os
from pathlib import Path
import socket
from statistics import median
import subprocess
from tempfile import TemporaryFile
from time import monotonic, sleep

import capacity_queues
from idle_rss import require_live

LO = "127.0.0.1"


def endpoints():
    # Reserve the front and the backend simultaneously. iperf3's UDP mode
    # needs its TCP control stream and UDP streams on the same logical port.
    with socket.socket() as front, socket.socket() as backend:
        front.bind((LO, 0))
        backend.bind((LO, 0))
        return front.getsockname()[1], backend.getsockname()[1]


@contextmanager
def server(iperf, port):
    with TemporaryFile() as output:
        proc = subprocess.Popen(
            [iperf, "-s", "-1", "-B", LO, "-p", str(port), "-J"],
            stdin=subprocess.DEVNULL, stdout=output,
        )
        try:
            deadline = monotonic() + 5
            while monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("iperf3 server exited during startup")
                # A connection probe would consume the one-shot server.
                with Path("/proc/net/tcp").open() as table:
                    listening = any(row.split()[1:4] == [
                        f"0100007F:{port:04X}", "00000000:0000", "0A"
                    ] for row in table)
                if listening:
                    break
                sleep(0.01)
            else:
                raise TimeoutError("iperf3 server did not listen")
            yield proc, output
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)


def validate_result(client, receiver, protocol, streams, duration):
    for report in (client, receiver):
        if "error" in report:
            raise ValueError(f"iperf3 error: {report['error']}")
        start = report["start"]["test_start"]
        if (start["protocol"], start["num_streams"], start["duration"], start["omit"]) != (
            protocol, streams, duration, 1
        ) or len(report["end"]["streams"]) != streams:
            raise ValueError("wrong iperf3 test settings")
    received = receiver["end"]["sum_received"]
    if received["bytes"] != client["end"]["sum_received"]["bytes"] or received["bytes"] <= 0:
        raise ValueError("inconsistent receiver byte totals")
    seconds = received["seconds"]
    if not duration * 0.9 < seconds < duration * 1.1:
        raise ValueError("unexpected iperf3 measurement interval")
    rate = received["bytes"] * 8 / seconds
    if not math.isclose(rate, received["bits_per_second"], rel_tol=1e-6):
        raise ValueError("inconsistent receiver rate")
    sent = client["end"]["sum_sent"]
    result = dict(rx_bytes=received["bytes"], seconds=seconds, rx_gbps=rate / 1e9,
                  tx_gbps=sent["bits_per_second"] / 1e9)
    if protocol == "UDP":
        packets, lost = received["packets"], received["lost_packets"]
        if packets <= 0 or not 0 <= lost <= packets:
            raise ValueError("invalid UDP packet counters")
        result.update(packets=packets, lost=lost, loss_pct=lost * 100 / packets,
                      jitter_ms=received["jitter_ms"])
    else:
        result["retransmits"] = sent["retransmits"]
    return result


def ticks(child):
    fields = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def sample(iperf, child, front, backend, forwarded, streams, mbps, duration, workers=None):
    protocol = "UDP" if mbps else "TCP"
    # The same local DNAT fixture is in the backend path of both legs.
    host, port = (LO, front) if forwarded else ("198.18.0.1", backend)
    args = [iperf, "-c", host, "-p", str(port), "-J", "-O", "1",
            "-t", str(duration), "-P", str(streams)]
    if mbps:
        args.extend(["-u", "-b", f"{mbps}M", "-l", "1200", "--pacing-timer", "100"])
    with server(iperf, backend) as (proc, output):
        start_cpu, start = ticks(child), monotonic()
        if workers is None:
            data = subprocess.check_output(args, timeout=duration + 15)
            extra = {}
        else:
            data, extra = capacity_queues.probe(args, front, workers, duration + 15)
        if proc.wait(timeout=5) != 0:
            raise RuntimeError("nonzero iperf3 server exit")
        elapsed, cpu_ticks = monotonic() - start, ticks(child) - start_cpu
        require_live(child)
        output.seek(0)
        result = validate_result(json.loads(data), json.loads(output.read(1 << 20)),
                                 protocol, streams, duration)
        result.update(extra)
        if forwarded:
            result["cli_cpu_cores"] = cpu_ticks / os.sysconf("SC_CLK_TCK") / elapsed
        return result


def summarize(rows):
    result = dict(median_gbps=median(row["rx_gbps"] for row in rows),
                  min_gbps=min(row["rx_gbps"] for row in rows))
    if "cli_cpu_cores" in rows[0]:
        result["median_cpu_cores"] = median(row["cli_cpu_cores"] for row in rows)
    if "lost" in rows[0]:
        result["loss_pct"] = 100 * sum(row["lost"] for row in rows) / sum(row["packets"] for row in rows)
    else:
        result["retransmits"] = sum(row["retransmits"] for row in rows)
    return result


def probe_queues(iperf, binary, relay, emit):
    rows = {0: [], None: [], 4: [], 16: []}
    for index in range(5):
        # Zero identifies direct, None uses the CLI default without an override.
        order = list(rows)
        offset = index % len(rows)
        for workers in order[offset:] + order[:offset]:
            front, backend = endpoints()
            with relay(binary, [front], [backend], "tcp_udp", workers or None) as child:
                result = sample(iperf, child, front, backend, workers != 0, 8, 250, 3, workers or 0)
            rows[workers].append(result)
            emit("queues", workers=workers, round=index + 1, **result)
    for workers, samples in rows.items():
        emit("queue_summary", workers=workers, rounds=len(samples), **summarize(samples),
             queue_drops=sum(sum(row["cli_queue_drops"]) for row in samples),
             middle_drops=sum(row["cli_middle_drops"] for row in samples),
             rcvbuf_errors=sum(row["kernel_rcvbuf_errors"] for row in samples))


def run(iperf, binary, relay, emit, smoke, probe):
    version = subprocess.check_output([iperf, "--version"], text=True, timeout=5)
    with open(iperf, "rb") as executable:
        emit("iperf", version=version.splitlines()[0], sha256=file_digest(executable, "sha256").hexdigest())
    if probe:
        return probe_queues(iperf, binary, relay, emit)
    rounds, duration = (1, 1) if smoke else (3, 3)
    cases = [(1, 0), (2, 10)] if smoke else [(1, 0), (4, 0), (8, 0), (4, 125), (8, 250)]
    for streams, mbps in cases:
        label = dict(protocol="UDP" if mbps else "TCP", streams=streams,
                     target_mbps=mbps * streams, duration=duration)
        rows = {"direct": [], "relvo": []}
        for index in range(rounds):
            front, backend = endpoints()
            with relay(binary, [front], [backend], "tcp_udp" if mbps else "tcp") as child:
                for path in (reversed(rows) if index % 2 else rows):
                    result = sample(iperf, child, front, backend, path == "relvo", streams, mbps, duration)
                    rows[path].append(result)
                    emit("sample", **label, path=path, round=index + 1, **result)
        for path, samples in rows.items():
            emit("summary", **label, path=path, rounds=rounds, **summarize(samples))
