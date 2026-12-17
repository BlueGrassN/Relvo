"""Use real control and data-plane sessions. No injected state or unverified transports."""
import concurrent.futures
from contextlib import closing
import sqlite3
import threading
import time
import uuid

from signed_tunnel_fixture.local import Api, TARGET, wait_until

# 1 KiB reserved from the 1 MiB per-task ceiling for RV/control framing.
PAYLOAD = 1024 * 1024 - 1024
# Offer (marker, seconds, length, size and UUID), READY, 32 chunk lengths,
# terminator and receipt. Both ends meter the same diagnostic control bytes.
METERED = PAYLOAD + 43 + 1 + 32 * 2 + 2 + 4


def measure(panel, entry, exit_node, scheme, *, barrier=None, endpoint=None, duration=1):
    api = Api(panel.root, panel.panel_port)
    api.cookies.update(panel.api.cookies)
    task = str(uuid.uuid4())
    req = dict(task_id=task, target_node_id=exit_node['id'], scheme=scheme,
               endpoint=endpoint or f'{TARGET}:{exit_node["ports"][scheme]}',
               duration_secs=duration, streams=1)
    if barrier:
        barrier.wait()
    start = time.monotonic()
    event = api.call('POST', f"/nodes/{entry['id']}/diag-throughput", req)
    assert event['task_id'] == task and event['completed']
    return event, time.monotonic() - start


def isolated_accounting(panel, route):
    def check():
        with closing(sqlite3.connect(f'file:{panel.root}/panel.db?mode=ro', uri=True)) as db:
            rows = db.execute("""
                SELECT n.name, SUM(d.diag_bytes), SUM(d.billed_bytes), SUM(d.raw_in_bytes),
                       SUM(d.raw_out_bytes), SUM(d.wire_rx_bytes), SUM(d.wire_tx_bytes)
                FROM traffic_delta d JOIN node n ON n.id=d.node_id
                WHERE d.route_id IN (?,?) GROUP BY n.name ORDER BY n.name
                """, (route, uuid.UUID(route).bytes)).fetchall()
        assert all(not any(row[2:]) for row in rows), rows
        if len(rows) < 2:
            return False
        assert rows == [(name, METERED, 0, 0, 0, 0, 0) for name in ('egress', 'ingress')], rows
        return True

    wait_until('both agents report unbilled diagnostic bytes', check, seconds=95)
    assert panel.api.call('GET', f'/routes/{route}')['traffic_used_bytes'] == 0
    print(f'PASS both agents reported exactly {METERED} diagnostic bytes, zero user and wire traffic, zero billed', flush=True)


def competed(panel, entry, exit_node, scheme):
    gate = threading.Barrier(2, timeout=10)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        events = list(pool.map(lambda _: measure(panel, entry, exit_node, scheme, barrier=gate), range(2)))
    blocked = [result for result in events if 'per-principal cooldown active' in
               (result[0].get('error') or {}).get('message', '')]
    assert len(blocked) == 1, [(e['stage_state'], e.get('error')) for e, _ in events]
    gate_event, _ = blocked[0]
    assert gate_event['stage_state'] == 'failed' and gate_event['throughput_mbps'] == 0
    print('PASS two concurrent requests to the same edge, exactly one cooldown rejection', flush=True)
    (event, elapsed), = [result for result in events if result not in blocked]
    assert event['stage_state'] == 'completed', event.get('error')
    assert not event.get('error') and event['throughput_mbps'] > 0
    measured = PAYLOAD * 8 / (event['throughput_mbps'] * 1e6)
    assert 0 < measured <= elapsed
    print(f'PASS {scheme} acknowledged delivery of {PAYLOAD} payload bytes in {measured:.6f}s, '
          f'{event["throughput_mbps"]:.2f} Mbps (loopback sample only)', flush=True)


def exercise(panel, entry, exit_node):
    for scheme in ('wss', 'tls'):
        path = [(exit_node, scheme)]
        route = panel.make_route(path, entry)
        panel.statuses(route, [entry, exit_node])
        # Nothing may cause a business dial while measuring diagnostics.
        before = panel.echo.calls
        event, _ = measure(panel, entry, exit_node, scheme, endpoint=f'{TARGET}:{panel.echo.port}')
        assert event['stage_state'] == 'failed' and event['throughput_mbps'] == 0
        reverse, _ = measure(panel, exit_node, entry, scheme)
        assert reverse['stage_state'] == 'failed' and reverse['throughput_mbps'] == 0
        print('PASS mismatched endpoint and reversed edge fail closed', flush=True)
        competed(panel, entry, exit_node, scheme)
        isolated_accounting(panel, route)
        assert panel.echo.calls == before
        panel.verify(route, entry, path)
        panel.delete(route, entry)
