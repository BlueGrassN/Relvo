"""Read /proc CPU ticks for the isolated CLI at each scale hold checkpoint."""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
from time import monotonic, sleep


def records(log):
    # tee may create its file after this observer starts. Limit both startup
    # and record waits. Never consume a partial JSON line as a checkpoint.
    deadline = monotonic() + 1800
    while not log.exists():
        if monotonic() >= deadline:
            raise TimeoutError("scale output never appeared")
        sleep(0.1)
    with log.open(encoding="utf-8") as stream:
        while monotonic() < deadline:
            position = stream.tell()
            line = stream.readline(65537)
            if len(line) > 65536:
                raise ValueError("oversized scale event")
            if line.endswith("\n"):
                yield json.loads(line)
                continue
            stream.seek(position)
            sleep(0.01)
    raise TimeoutError("scale observation exceeded 30 minutes")


def match(binary):
    found = []
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (proc / "exe").samefile(binary):
                found.append(proc)
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    if len(found) != 1 or (found[0] / "ns/net").samefile("/proc/self/ns/net"):
        raise RuntimeError("expected one CLI instance in a separate network namespace")
    return found[0]


def ticks(proc, binary):
    if not (proc / "exe").samefile(binary):
        raise RuntimeError("CLI process changed")
    # Linux proc_pid_stat: fields 14 and 15 are utime and stime, 22 is
    # starttime. Split after comm, which may itself contain parentheses.
    fields = (proc / "stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()
    return fields[19], int(fields[11]) + int(fields[12])


def observe(log, binary):
    rows = records(log)
    host = next(rows)
    if host["event"] != "host" or host["stage"] != "scale":
        raise ValueError("expected fresh scale log")
    if not binary.is_file() or not binary.samefile(host["binary"]):
        raise ValueError("unexpected scale CLI path")
    with binary.open("rb") as executable:
        if file_digest(executable, "sha256").hexdigest() != host["sha256"]:
            raise ValueError("scale CLI digest mismatch")
    rate = os.sysconf("SC_CLK_TCK")
    proc = None
    periods = measured = 0
    for row in rows:
        if row["event"] == "scale":
            periods = row["hold_s"] // 10
        elif row["event"] == "ready":
            proc = match(binary)
        elif row["event"] == "snapshot" and row["phase"] == "after_idle":
            if not periods or proc is None:
                raise ValueError("expected sustained scale run")
            identity, base = ticks(proc, binary)
            start = monotonic()
            print(json.dumps(dict(event="start", sha256=host["sha256"],
                                  ticks_per_second=rate, initial_ticks=base)), flush=True)
        elif row["event"] == "hold":
            current, total = ticks(proc, binary)
            elapsed = monotonic() - start
            measured += 1
            if current != identity or measured != row["period"] or total < base:
                raise ValueError("inconsistent CPU sampling")
            print(json.dumps(dict(event="hold", period=measured, elapsed_s=round(elapsed, 4),
                                  ticks=total, cumulative_cores=(total - base) / rate / elapsed)),
                  flush=True)
        elif row["event"] == "complete":
            if not measured or periods != measured:
                raise ValueError("incomplete CPU sampling")
            print(json.dumps(dict(event="complete", periods=measured)))
            return


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scale_log", type=Path)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    observe(args.scale_log, args.binary)
