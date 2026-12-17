"""Recompute the 120 s qualification rollup from the four JSONL outputs."""

import argparse
from hashlib import sha256
import json
from math import isclose
from pathlib import Path
from statistics import median

PAIRS, RULES, PERIODS = 100_000, 10_000, 12


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def records(directory, stage):
    with (directory / f"{stage}.jsonl").open("rb") as source:
        data = source.read(1024 * 1024 + 1)
    require(0 < len(data) <= 1024 * 1024, f"{stage}: unexpected log size")
    rows = [json.loads(line) for line in data.splitlines()]
    require(rows[-1]["event"] == "complete", f"{stage}: incomplete")
    if stage != "hold-cpu":
        require(rows[0]["event"] == "host" and rows[0]["stage"] == rows[-1]["stage"] == stage,
                f"{stage}: wrong stage")
    return rows


def events(rows, event):
    return [row for row in rows if row["event"] == event]


def digest(phases, first, count):
    # Construct expected bytes directly from the public challenge format.
    result = sha256()
    for phase in phases:
        for index in range(first, first + count):
            result.update(sha256(phase + index.to_bytes(8, "big")).digest())
    return result.hexdigest()


def verify_scale(rows, cpu):
    spec, = events(rows, "scale")
    require((spec["rules"], spec["pairs"], spec["backends"], spec["idle_s"], spec["hold_s"])
            == (RULES, PAIRS, 32, 5, PERIODS * 10), "unexpected scale workload")
    first, last = events(rows, "verified")
    for label, row in (("initial", first), ("final", last)):
        require((row["phase"], row["pairs"], row["rules"]) == (label, PAIRS, RULES),
                f"{label}: incomplete coverage")
        require(row["sha256"] == digest([label.encode()], 0, PAIRS), f"{label}: echo mismatch")

    snapshots = events(rows, "snapshot")
    for name, row in zip(("before_idle", "after_idle", "after_hold", "drained"),
                         snapshots, strict=True):
        expected = 0 if name == "drained" else PAIRS
        require((row["phase"], row["ingress"], row["egress"], row["listeners"])
                == (name, expected, expected, RULES), f"{name}: TCP endpoint totals")
        require(row["cli_fds"] >= RULES + 2 * expected and row["rss_bytes"] > 0,
                f"{name}: incorrect resource sample")

    require(cpu[0]["event"] == "start" and cpu[-1]["periods"] == PERIODS, "CPU coverage")
    holds = events(rows, "hold")
    ticks, hz = cpu[0]["initial_ticks"], cpu[0]["ticks_per_second"]
    previous = ticks
    for i, row, usage in zip(range(PERIODS), holds, events(cpu, "hold"), strict=True):
        require((row["period"], row["cohort"], row["active"], row["verified"])
                == (i + 1, i % 10, RULES, 10 * RULES), "incomplete hold coverage")
        require(row["cli_fds"] >= RULES + 2 * PAIRS and row["rss_bytes"] > 0, "hold resources")
        phases = [b"hold" + tick.to_bytes(8, "big") for tick in range(10 * i, 10 * i + 10)]
        require(row["sha256"] == digest(phases, RULES * (i % 10), RULES), "hold digest mismatch")
        require(usage["period"] == i + 1 and usage["ticks"] >= previous, "CPU period mismatch")
        require(row["elapsed_s"] >= 10 * (i + 1) - 0.001
                and abs(row["elapsed_s"] - usage["elapsed_s"]) < 1, "checkpoint timing")
        previous = usage["ticks"]
        cores = (previous - ticks) / hz / usage["elapsed_s"]
        require(isclose(cores, usage["cumulative_cores"], abs_tol=1e-4), "inconsistent CPU")
    return dict(roundtrips=2 * PAIRS + sum(h["verified"] for h in holds),
                hold_seconds=holds[-1]["elapsed_s"], cli_cores=cores,
                rss_range=[min(h["rss_bytes"] for h in holds), max(h["rss_bytes"] for h in holds)],
                fd_range=[min(h["cli_fds"] for h in holds), max(h["cli_fds"] for h in holds)])


def summarize(samples, udp):
    for row in samples:
        require(2.7 < row["seconds"] < 3.3 and row["rx_bytes"] > 0, "empty or short sample")
        rate = row["rx_bytes"] * 8 / row["seconds"] / 1e9
        require(isclose(row["rx_gbps"], rate), "inconsistent receiver bytes or rate")
    result = dict(median_gbps=median(s["rx_gbps"] for s in samples))
    if samples[0]["path"] == "relvo":
        result["median_cpu_cores"] = median(s["cli_cpu_cores"] for s in samples)
    if udp:
        for sample in samples:
            require(sample["packets"] > 0 and 0 <= sample["lost"] <= sample["packets"],
                    "invalid datagram totals")
        lost = sum(s["lost"] for s in samples)
        packets = sum(s["packets"] for s in samples)
        result.update(loss_pct=100 * lost / packets, lost=lost, packets=packets)
    else:
        result["retransmits"] = sum(s["retransmits"] for s in samples)
    return result


def verify_throughput(rows):
    data, summaries = events(rows, "sample"), events(rows, "summary")
    require(len(data) == 30 and len(summaries) == 10, "throughput coverage")
    result = []
    for streams, mbps in ((1, 0), (4, 0), (8, 0), (4, 500), (8, 2000)):
        for path in ("direct", "relvo"):
            key = dict(protocol="UDP" if mbps else "TCP", streams=streams,
                       target_mbps=mbps, duration=3, path=path)
            samples = [s for s in data if key.items() <= s.items()]
            require([s["round"] for s in samples] == [1, 2, 3], "missing or repeated round")
            summary, = [s for s in summaries if key.items() <= s.items()]
            values = summarize(samples, mbps > 0)
            for field, value in values.items():
                if field not in ("lost", "packets"):
                    require(isclose(summary[field], value), f"inconsistent {field}")
            result.append({**key, **values})
    return result


def verify(directory):
    smoke, scale, cpu, rates = (records(directory, name) for name in
                                ("smoke", "scale", "hold-cpu", "throughput"))
    digest_set = {rows[0]["sha256"] for rows in (smoke, scale, cpu, rates)}
    require(len(digest_set) == 1, "mixed CLI versions")
    require(events(smoke, "iperf") == events(rates, "iperf") and len(events(rates, "iperf")) == 1,
            "mixed iperf versions")
    return dict(sha256=scale[0]["sha256"], scale=verify_scale(scale, cpu),
                throughput=verify_throughput(rates))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(verify(parser.parse_args().directory), indent=2, allow_nan=False))
