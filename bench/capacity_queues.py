"""Correlate UDP receiver loss with Linux socket queue counters."""

from pathlib import Path
import subprocess
from tempfile import TemporaryFile
from time import monotonic


def queues(rows, port):
    values = {}
    for row in rows:
        fields = row.split()
        if fields[1] == f"0100007F:{port:04X}" and fields[2] == "00000000:0000":
            # Socket inode -> (receive queue occupancy in bytes, drops).
            values[fields[9]] = int(fields[4].split(":")[1], 16), int(fields[-1])
    return values


def capture(front):
    with Path("/proc/net/udp").open() as table:
        next(table)
        readings = queues(table, front)
    with Path("/proc/net/snmp").open() as table:
        names, values = [row.split()[1:] for row in table if row.startswith("Udp:")]
    counters = dict(zip(names, map(int, values), strict=True))
    return readings, counters["RcvbufErrors"]


def probe(args, front, workers, timeout):
    first, before = capture(front)
    if not first or (workers and len(first) != workers):
        raise RuntimeError("incorrect SO_REUSEPORT socket count")
    peak = samples = 0
    estimates = []
    with TemporaryFile() as output:
        start = monotonic()
        client = subprocess.Popen(args, stdout=output, stdin=subprocess.DEVNULL)
        try:
            while client.poll() is None:
                if monotonic() - start > timeout:
                    raise TimeoutError("iperf3 UDP client timed out")
                try:
                    client.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    pass
                current, _ = capture(front)
                if current.keys() != first.keys():
                    raise RuntimeError("listener set changed")
                samples += 1
                peak = max(peak, max(pair[0] for pair in current.values()))
                estimates.append((monotonic() - start, sum(pair[1] for pair in current.values())))
            if client.returncode != 0:
                raise RuntimeError("iperf3 UDP client failed")
            output.seek(0)
            data = output.read(1 << 20)
        finally:
            if client.poll() is None:
                client.kill()
            client.wait(timeout=5)
    last, after = capture(front)
    if last.keys() != first.keys():
        raise RuntimeError("listener replaced during UDP probe")
    drops = sorted((last[key][1] - first[key][1] for key in first), reverse=True)
    # Timing excludes the first and last ~1.5 seconds to separate sustained
    # loss from possible startup effects. Exact iperf intervals are separate.
    middle = [drops for second, drops in estimates if 1.5 <= second <= 3.5]
    if len(middle) < 2:
        raise RuntimeError("missing mid-run queue samples")
    return data, dict(cli_queue_count=len(first), cli_queue_drops=drops, cli_middle_drops=middle[-1] - middle[0],
                      cli_peak_queue_bytes=peak, kernel_rcvbuf_errors=after - before,
                      probe_samples=samples)
