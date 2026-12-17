"""Keep authenticated three-hop traffic live while the real panel is stopped."""
from contextlib import closing, contextmanager
import secrets
import socket
import sqlite3
import subprocess
import time
from uuid import UUID

from .local import Echo, LO, TARGET, owned_listeners, process_alive, wait_until

UP, DOWN = 32768, 48441


def exchange(client, peer):
    request = secrets.token_bytes(UP)
    client.sendall(request)
    assert Echo.read(peer, UP) == request, "upstream payload mismatch"
    response = secrets.token_bytes(DOWN)
    peer.sendall(response)
    assert Echo.read(client, DOWN) == response, "downstream payload mismatch"


@contextmanager
def stream(port, listener):
    with socket.create_connection((LO, port), timeout=4) as client:
        # Supply data before awaiting a connection to allow first-packet checks.
        request = secrets.token_bytes(UP)
        client.sendall(request)
        with listener.accept()[0] as peer:
            peer.settimeout(4)
            assert Echo.read(peer, UP) == request, "first upstream payload mismatch"
            response = secrets.token_bytes(DOWN)
            peer.sendall(response)
            assert Echo.read(client, DOWN) == response, "first downstream payload mismatch"
            yield client, peer


def totals(root, route):
    with closing(sqlite3.connect(f"file:{root}/panel.db?mode=ro", uri=True)) as db:
        return db.execute("""
            SELECT n.name, d.leg_role, count(*), sum(d.raw_in_bytes), sum(d.raw_out_bytes),
                   sum(d.wire_rx_bytes), sum(d.wire_tx_bytes)
            FROM traffic_delta d JOIN node n ON n.id=d.node_id
            WHERE d.route_id IN (?,?) GROUP BY n.name,d.leg_role ORDER BY n.name
            """, (route, UUID(route).bytes)).fetchall()


def verify_replay(fixture, route, count, request_size=UP, reply_size=DOWN):
    up, down = count * request_size, count * reply_size
    wire = up + down
    roles = {"ingress": "ingress", "relay-a": "relay", "relay-b": "relay", "egress": "egress"}
    previous = []

    def check():
        rows = totals(fixture.root, route)
        if rows != previous:
            print("replayed (node, role, rows, in, out, rx, tx)", rows, flush=True)
            previous[:] = rows
        if {r[0]: r[1] for r in rows} != roles or len(rows) != len(roles):
            return False
        for name, _, _, raw_in, raw_out, rx, tx in rows:
            if (rx, tx) != (wire, wire):
                return False
            expected = (up, down) if name == "ingress" else (0, 0)
            if (raw_in, raw_out) != expected:
                return False
        return True

    wait_until("four exact, single-counted traffic legs", check, seconds=120)
    items = fixture.api.call("GET", f"/traffic/routes/{route}/rollups?bucket_type=hour")["items"]
    full = tuple(sum(row[field] for row in items) for field in
                 ("raw_in_bytes", "raw_out_bytes", "wire_bytes"))
    assert full == (up, down, 2 * wire), f"wrong hourly rollups {full}"
    print(f"PASS: replayed {count} exchanges, hourly totals {full}, each node rx=tx={wire}", flush=True)


def exercise(fixture, ingress, path, seconds):
    nodes = [ingress] + [node for node, _ in path]
    # Only the launcher-created loopback stack can contain the test address.
    # Direct just this origin port to 127.0.0.1, as in test-loopback-netns.sh.
    assert socket.if_nameindex() == [(1, "lo")]
    with socket.socket() as listener:
        listener.bind((LO, 0))
        port = listener.getsockname()[1]
        assert port not in fixture.allocated and port != fixture.echo.port
        fixture.allocated.add(port)
        subprocess.run(["nft", "-f", "-"], input=f"""
            add table ip relvo_outage
            add chain ip relvo_outage output {{ type nat hook output priority dstnat; }}
            add rule ip relvo_outage output ip daddr {TARGET} tcp dport {port} dnat to {LO}
        """, text=True, check=True, timeout=4)
        listener.listen()
        listener.settimeout(4)
        route = fixture.make_route(path, ingress, port)
        fixture.statuses(route, nodes)
        assert fixture.user_port in owned_listeners(ingress["process"])
        for node, kind in path:
            assert node["ports"][kind] in owned_listeners(node["process"])
        with stream(fixture.user_port, listener) as pair:
            fixture.children.stop(fixture.panel_process)
            assert fixture.panel_process.poll() is not None
            before = totals(fixture.root, route)
            start = time.monotonic()
            fresh = 0
            print(f"Panel exited, starting {seconds}s offline interval", flush=True)
            for tick in range(1, seconds + 1):
                time.sleep(max(0, start + tick - time.monotonic()))
                exchange(*pair)
                if tick % 5 == 0:
                    with stream(fixture.user_port, listener):
                        fresh += 1
                if tick % 60 == 0 or tick == seconds:
                    for node in nodes:
                        process_alive(node["process"], node["name"])
                    print(f"offline {time.monotonic() - start:.3f}s established={tick} new={fresh}",
                          flush=True)
            assert time.monotonic() - start >= seconds
            assert totals(fixture.root, route) == before
            wal_sizes = [(n["state"] / "traffic.wal").stat().st_size for n in nodes]
            assert min(wal_sizes) > 0
            print(f"Agent traffic WAL sizes before restart: {wal_sizes}", flush=True)
            fixture.restart_panel()
            exchange(*pair)
            verify_replay(fixture, route, seconds + 2 + fresh)
            # Check both flows again after all four control links have
            # delivered the previous counters, with the original stream intact.
            exchange(*pair)
        with stream(fixture.user_port, listener):
            fresh += 1
        verify_replay(fixture, route, seconds + 3 + fresh)
        fixture.delete(route, ingress)
