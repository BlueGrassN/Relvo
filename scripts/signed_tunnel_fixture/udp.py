"""Real signed UDP projections, connected target sockets, and live cutover."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time

from .local import LO, TARGET, process_alive, wait_until
from .outage import verify_replay

UP, DOWN, CLIENTS = 1200, 836, 8


def bound(stack):
    sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    sock.bind((LO, 0))
    sock.settimeout(5)
    return sock


def sockets(node, protocol, state, port):
    """Owned socket inodes on the requested local port in this isolated netns."""
    root = Path(f'/proc/{node["process"].pid}')
    process_alive(node["process"], node["name"])
    owned = set()
    for fd in (root / "fd").iterdir():
        try:
            dest = os.readlink(fd)
        except FileNotFoundError:
            continue
        if dest.startswith("socket:["):
            owned.add(dest[8:-1])
    return {fields[9] for line in (root / "net" / protocol).read_text().splitlines()[1:]
            if (fields := line.split())[3] == state and fields[9] in owned and
            int(fields[1].rsplit(":", 1)[1], 16) == port}


def links(path):
    return [sockets(node, "tcp", "01", node["ports"][kind]) for node, kind in path]


def exchange(clients, origin, user_port):
    messages = {secrets.token_bytes(UP): index for index in range(len(clients))}
    for data, index in messages.items():
        clients[index].sendto(data, (LO, user_port))
    senders = {}
    for _ in clients:
        received, peer = origin.recvfrom(2048)
        index = messages.pop(received)
        senders[index] = peer
    assert len(set(senders.values())) == len(clients)
    replies = [secrets.token_bytes(DOWN) for _ in clients]
    for index in reversed(range(len(clients))):
        origin.sendto(replies[index], senders[index])
    for client, expected in zip(clients, replies):
        actual, source = client.recvfrom(2048)
        assert actual == expected and source == (LO, user_port)
    return senders


def exercise(fixture, ingress, path):
    assert socket.if_nameindex() == [(1, "lo")]
    nodes = [ingress] + [node for node, _ in path]
    with ExitStack() as stack:
        current, changed = bound(stack), bound(stack)
        port, replacement = current.getsockname()[1], changed.getsockname()[1]
        assert fixture.user_port not in (port, replacement)
        subprocess.run(["nft", "-f", "-"], input=f"""
            add table ip relvo_shared_udp
            add chain ip relvo_shared_udp output {{ type nat hook output priority dstnat; }}
            add rule ip relvo_shared_udp output ip daddr {TARGET} udp dport {{ {port}, {replacement} }} dnat to {LO}
        """, text=True, check=True, timeout=4)
        route = fixture.make_route(path, ingress, port, protocol="udp")
        fixture.statuses(route, nodes)
        assert len(sockets(ingress, "udp", "07", fixture.user_port)) == 1
        assert not sockets(ingress, "tcp", "0A", fixture.user_port)
        clients = [bound(stack) for _ in range(CLIENTS)]
        first = exchange(clients, current, fixture.user_port)
        shared = links(path)
        assert all(len(hop) == 1 for hop in shared), "expected one authenticated connection per hop"
        for _ in range(2):
            assert exchange(clients, current, fixture.user_port) == first
            assert links(path) == shared
        print("PASS: signed UDP over TLS/WSS/TLS, 8 simultaneous clients, 24 exchanges on one stream", flush=True)
        verify_replay(fixture, route, 3 * CLIENTS, UP, DOWN)

        prior = {row["node_id"]: row["applied_version"] for row in
                 fixture.api.call("GET", f"/routes/{route}/status")}
        target = dict(host=TARGET, port=replacement, allow_private_lan=True)
        fixture.api.call("PATCH", f"/routes/{route}", {"targets": [target]})
        fixture.statuses(route, nodes, prior)
        wait_until("obsolete transport sessions retired", lambda: not any(links(path)))
        for old_peer in first.values():
            current.sendto(b"retired", old_peer)
        switched = exchange(clients, changed, fixture.user_port)
        new = links(path)
        assert all(len(hop) == 1 and hop != old for hop, old in zip(new, shared))
        verify_replay(fixture, route, 4 * CLIENTS, UP, DOWN)
        swap(fixture, route, ingress, path, clients, current, changed, switched)
        exhaust(fixture, route, ingress, path[-1], clients, changed)
        fixture.api.call("DELETE", f"/routes/{route}", status=204)
        wait_until("withdrawn UDP user port", lambda: not sockets(ingress, "udp", "07", fixture.user_port))
        wait_until("all withdrawn transport sessions closed", lambda: not any(links(path)))
        clients[0].sendto(b"withdrawn", (LO, fixture.user_port))
        for origin in (current, changed):
            origin.settimeout(.2)
            try:
                origin.recvfrom(2048)
            except TimeoutError:
                continue
            raise AssertionError("obsolete UDP permission delivered a packet")
        print("PASS: signed UDP target replacement and deletion retired every old leg", flush=True)


def swap(fixture, route, ingress, path, clients, direct, tunneled, previous):
    """Same port and client tuples. Each PATCH must revoke every old queue."""
    user_port = fixture.user_port
    prior_sockets = sockets(ingress, "udp", "07", user_port)
    expected_queues = min(16, len(os.sched_getaffinity(0)))
    one = [path[-1]]
    before = tunneled
    for desired, origin in [([], direct), (one, tunneled), ([], direct), (one, tunneled)]:
        before_status = {row["node_id"]: row["applied_version"] for row in
                         fixture.api.call("GET", f"/routes/{route}/status")}
        target = dict(host=TARGET, port=origin.getsockname()[1], allow_private_lan=True)
        start = time.monotonic()
        fixture.api.call("PATCH", f"/routes/{route}",
                         {"targets": [target], "hops": fixture.hops(desired)})
        fixture.statuses(route, [ingress] + [node for node, _ in desired], before_status)
        current = sockets(ingress, "udp", "07", user_port)
        assert current & prior_sockets, "all sockets for the selected UDP port were closed"
        assert not sockets(ingress, "tcp", "0A", user_port)
        if not desired:
            wait_until("tunnel closed when changing to direct UDP", lambda: not any(links(path)))
            assert len(current) == expected_queues, (len(current), expected_queues)
        else:
            assert len(current) == 1, "direct workers kept the old UDP queues"
        for peer in previous.values():
            before.sendto(b"former path", peer)
        for _ in range(3):
            previous = exchange(clients, origin, user_port)
        if desired:
            assert len(links(one)[0]) == 1
        before.settimeout(.1)
        try:
            before.recvfrom(2048)
        except TimeoutError:
            pass
        else:
            raise AssertionError("old path received a post-switch datagram")
        before.settimeout(5)
        elapsed = time.monotonic() - start
        assert elapsed < 6, f"UDP handover exceeded deadline: {elapsed:.3f}s"
        print(f"PASS: UDP PATCH to {'TLS' if desired else 'direct'} with {len(current)} "
              f"queue(s) and 24 exchanges in {elapsed * 1000:.0f} ms", flush=True)
        before, prior_sockets = origin, current


def exhaust(fixture, route, ingress, leg, clients, origin):
    """Prove an exhausted stream rotates without recycling a still-protected port."""
    egress, _ = leg
    path = [leg]
    before_status = {row["node_id"]: row["applied_version"] for row in
                     fixture.api.call("GET", f"/routes/{route}/status")}
    fixture.api.call("PATCH", f"/routes/{route}", {"udp_idle_timeout_secs": 1})
    fixture.statuses(route, [ingress, egress], before_status)
    wait_until("new UDP idle policy", lambda: not any(links(path)))

    # The launcher checked the parent's namespace fd before configuring this
    # isolated loopback. Do not modify another namespace, even on a setns.
    if (os.stat("/proc/self/ns/net").st_ino != fixture.options.isolated_netns
            or socket.if_nameindex() != [(1, "lo")]):
        raise RuntimeError("not in the launcher's private test namespace")
    port_range = Path("/proc/sys/net/ipv4/ip_local_port_range")
    prior = port_range.read_text()
    start = 21000
    ports = range(start, start + CLIENTS)
    with (fixture.root / (egress["name"] + ".log")).open("rb") as log:
        log.seek(0, os.SEEK_END)
        try:
            port_range.write_text(f"{ports[0]} {ports[-1]}\n")
            senders = exchange(clients, origin, fixture.user_port)
            assert {port for _, port in senders.values()} == set(ports)
            active = links(path)
            assert len(active[0]) == 1
            # One live client pins the authenticated stream while its seven
            # siblings go idle. Their source ports remain in the history.
            for _ in range(6):
                time.sleep(.2)
                current = exchange(clients[:1], origin, fixture.user_port)
                assert current[0] == senders[0] and links(path) == active
            assert [p for p in ports if sockets(egress, "udp", "01", p)] == [senders[0][1]]
            started = time.monotonic()
            for client in clients[1:4]:
                client.sendto(b"unassigned", (LO, fixture.user_port))
            wait_until("port collision stream retirement", lambda: not any(links(path)), seconds=4)
            elapsed = time.monotonic() - started
            tail = log.read(128 * 1024 + 1)
            assert len(tail) <= 128 * 1024
            assert any(b"UdpMux source port history exhausted" in line and
                       b"collisions=24" in line and b"active=1" in line for line in tail.splitlines())
            assert not any(sockets(egress, "udp", "01", p) for p in ports)
        finally:
            port_range.write_text(prior)
    # Any unassigned payload reaching the target or a stale client reply
    # would fail the next per-client independent challenge.
    for peer in senders.values():
        origin.sendto(b"retired", peer)
    exchange(clients, origin, fixture.user_port)
    fresh = links(path)
    assert len(fresh[0]) == 1 and fresh != active
    print(f"PASS: UDP retired after 24 source-port collisions with one active client in "
          f"{elapsed * 1000:.0f} ms, authenticated a new stream and served 8 clients", flush=True)
