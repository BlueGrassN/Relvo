"""Prove that each live front has a distinct, working backend connection."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import resource
import socket
from time import monotonic, sleep

from idle_rss import positive_kb, require_live

LO = "127.0.0.1"
GIB = 1 << 30
BATCH = 256
TIMEOUT = 15


def available_bytes():
    # Include any finite cgroup v2 limit on the process or an ancestor.
    available = positive_kb(Path("/proc/meminfo").read_text(), "MemAvailable") * 1024
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if not line.startswith("0::/"):
            continue
        current = Path("/sys/fs/cgroup")
        for part in ("", *Path(line[4:]).parts):
            if part == "..":
                raise RuntimeError("cannot determine cgroup memory limit")
            current /= part
            maximum = current / "memory.max"
            if maximum.exists() and (raw := maximum.read_text().strip()) != "max":
                available = min(available, int(raw) - int((current / "memory.current").read_text()))
    return available


def check_resources(count, rules, targets, emit):
    available = available_bytes()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    required = 2 * count + rules + 1024
    low, high = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    emit("resources", available_bytes=available, required_nofile=required, ports=[low, high])
    if available < (12 if count >= 100_000 else 1) * GIB:
        raise RuntimeError("insufficient available memory")
    if hard < required:
        raise RuntimeError("raise the hard file descriptor limit before testing")
    if high - low + 1 - rules - targets < 2 * (count // targets + 1):
        raise RuntimeError("insufficient ephemeral port headroom")
    tracking = Path("/proc/sys/net/netfilter")
    if (tracking / "nf_conntrack_max").exists():
        room = int((tracking / "nf_conntrack_max").read_text())
        room -= int((tracking / "nf_conntrack_count").read_text())
        if room < 2 * count + 1024:
            raise RuntimeError("insufficient connection tracking capacity")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(required, soft), hard))


def count_tcp(rows, fronts, targets):
    # TCP IPv4 endpoint format in /proc/net/tcp is native-endian hex.
    front_set = {f"0100007F:{port:04X}" for port in fronts}
    target_set = {f"010012C6:{port:04X}" for port in targets}  # 198.18.0.1
    listening = set()
    inbound = outbound = 0
    for line in rows:
        _, local, remote, state, _ = line.split(None, 4)
        if state == "0A" and local in front_set:
            listening.add(local)
        if state == "01":
            inbound += local in front_set
            outbound += remote in target_set
    return len(listening), inbound, outbound


def usage(child):
    require_live(child)
    proc = Path(f"/proc/{child.pid}")
    with os.scandir(proc / "fd") as entries:
        descriptors = sum(1 for _ in entries)
    rss = positive_kb((proc / "smaps_rollup").read_text(), "Rss") * 1024
    return descriptors, rss


def snapshot(child, fronts, targets, count, stage, emit):
    require_live(child)
    proc = Path(f"/proc/{child.pid}")
    with (proc / "net/tcp").open() as table:
        next(table)
        listeners, ingress, egress = count_tcp(table, fronts, targets)
    descriptors, rss = usage(child)
    emit("snapshot", phase=stage, listeners=listeners, ingress=ingress, egress=egress,
         cli_fds=descriptors, rss_bytes=rss)
    if (listeners, ingress, egress) != (len(fronts), count, count):
        raise RuntimeError(f"expected {count} established pairs at {stage}")
    if descriptors < len(fronts) + 2 * count:
        raise RuntimeError(f"inconsistent CLI descriptor count at {stage}")


def tcp():
    sock = socket.socket()
    sock.settimeout(TIMEOUT)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def listen():
    sock = tcp()
    sock.bind((LO, 0))
    sock.listen(1024)
    return sock


def reserve_fronts(count):
    with ExitStack() as stack:
        ports = []
        for _ in range(count):
            sock = stack.enter_context(tcp())
            sock.bind((LO, 0))
            ports.append(sock.getsockname()[1])
        return ports


def challenge(index, phase):
    return sha256(phase + index.to_bytes(8, "big")).digest()


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ValueError("premature EOF")
        data.extend(chunk)
    return bytes(data)


def validate_replies(indices, clients, phase, digest):
    for index in indices:
        expected = challenge(index, phase)
        received = read_exact(clients[index], len(expected))
        if received != expected:
            raise ValueError(f"client {index} received an incorrect reply")
        digest.update(received)


def open_batch(indices, fronts, listeners, clients, peers, digest):
    # TCP accept order is not a routing guarantee. Authenticate the exact
    # (stream, destination) assignment with a distinct challenge per stream.
    pending = [{} for _ in listeners]
    for index in indices:
        rule = index % len(fronts)
        request = challenge(index, b"initial")
        client = tcp()
        clients.append(client)
        client.connect((LO, fronts[rule]))
        client.sendall(request)
        pending[rule % len(listeners)][request] = index
    for listener, expected in zip(listeners, pending, strict=True):
        while expected:
            peer, _ = listener.accept()
            peer.settimeout(TIMEOUT)
            request = read_exact(peer, 32)
            if request not in expected:
                peer.close()
                raise ValueError("unrecognized or misrouted request at target")
            index = expected.pop(request)
            peers[index] = peer
            peer.sendall(request)
    validate_replies(indices, clients, b"initial", digest)


def exchange(indices, clients, peers, phase, digest):
    for index in indices:
        clients[index].sendall(challenge(index, phase))
    for index in indices:
        request = read_exact(peers[index], 32)
        if request != challenge(index, phase):
            raise ValueError(f"target {index} received an incorrect post-idle request")
        peers[index].sendall(request)
    validate_replies(indices, clients, phase, digest)


def sustain(child, clients, peers, seconds, emit):
    # Ten cohorts, each with one stream on every rule. Rotate cohorts every
    # ten rounds. Slow hosts may exceed the requested duration; never skip a
    # validation round to catch up with the one-per-second schedule.
    width = len(clients) // 10
    start = monotonic()
    for period in range(seconds // 10):
        digest = sha256()
        first = (period % 10) * width
        indices = range(first, first + width)
        for tick in range(period * 10, period * 10 + 10):
            sleep(max(0, start + tick - monotonic()))
            phase = b"hold" + tick.to_bytes(8, "big")
            exchange(indices, clients, peers, phase, digest)
        sleep(max(0, start + (period + 1) * 10 - monotonic()))
        descriptors, rss = usage(child)
        emit("hold", period=period + 1, cohort=period % 10, active=width,
             verified=10 * width, elapsed_s=round(monotonic() - start, 4),
             cli_fds=descriptors, rss_bytes=rss, sha256=digest.hexdigest())
        if available_bytes() < 4 * GIB:
            raise RuntimeError("insufficient memory to continue sustained traffic")


def finish(indices, clients, peers):
    for index in indices:
        clients[index].shutdown(socket.SHUT_WR)
    for index in indices:
        if peers[index].recv(1):
            raise ValueError(f"trailing bytes at target {index}")
        peers[index].close()
    for index in indices:
        if clients[index].recv(1):
            raise ValueError(f"trailing bytes at client {index}")
        clients[index].close()


def exercise(child, fronts, listeners, targets, count, idle, hold_seconds, emit):
    clients = []
    peers = [None] * count
    try:
        initial = sha256()
        start = monotonic()
        for first in range(0, count, BATCH):
            indices = range(first, min(count, first + BATCH))
            open_batch(indices, fronts, listeners, clients, peers, initial)
            if first % (BATCH * 16) == 0:
                require_live(child)
                if count >= 100_000 and available_bytes() < 4 * GIB:
                    raise RuntimeError("stopping before exhausting available RAM")
            if first == 0 or first // 10_000 != (first + len(indices)) // 10_000:
                emit("ramp", verified=len(clients))
        emit("verified", phase="initial", pairs=count, rules=len(fronts),
             elapsed_s=round(monotonic() - start, 4), sha256=initial.hexdigest())
        snapshot(child, fronts, targets, count, "before_idle", emit)
        sleep(idle)
        snapshot(child, fronts, targets, count, "after_idle", emit)
        if hold_seconds:
            sustain(child, clients, peers, hold_seconds, emit)
            snapshot(child, fronts, targets, count, "after_hold", emit)
        final = sha256()
        start = monotonic()
        for first in range(0, count, len(fronts)):
            exchange(range(first, first + len(fronts)), clients, peers, b"final", final)
        emit("verified", phase="final", pairs=count, rules=len(fronts),
             elapsed_s=round(monotonic() - start, 4), sha256=final.hexdigest())
        for first in range(0, count, BATCH):
            finish(range(first, min(first + BATCH, count)), clients, peers)
        snapshot(child, fronts, targets, 0, "drained", emit)
    finally:
        for sock in clients:
            sock.close()
        for peer in peers:
            if peer is not None:
                peer.close()


def run(binary, relay, emit, smoke, hold_seconds):
    rules, count, shards, idle = (64, 640, 8, 1) if smoke else (10_000, 100_000, 32, 5)
    limits = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        check_resources(count, rules, shards, emit)
        with ExitStack() as stack:
            listeners = [stack.enter_context(listen()) for _ in range(shards)]
            targets = [s.getsockname()[1] for s in listeners]
            fronts = reserve_fronts(rules)
            emit("scale", pairs=count, rules=rules, backends=shards, idle_s=idle,
                 hold_s=hold_seconds)
            with relay(binary, fronts, targets, "tcp") as child:
                exercise(child, fronts, listeners, targets, count, idle, hold_seconds, emit)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, limits)
