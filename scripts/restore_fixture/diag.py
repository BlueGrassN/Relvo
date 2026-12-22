"""Use real control and data-plane sessions. No injected state or unverified transports."""
import concurrent.futures
from contextlib import closing
import sqlite3
import threading
import time
import uuid

from signed_tunnel_fixture.local import Api, TARGET, wait_until

# Explicit small budget to make the exact independent byte ledger predictable.
PAYLOAD = 1024 * 1024 - 1024
# Offer (signed limits, stream index and UUID), READY, 32 chunk lengths,
# terminator and receipt. Both ends meter the same diagnostic control bytes.
METERED = PAYLOAD + 54 + 1 + 32 * 2 + 2 + 4


def measure(panel, entry, exit_node, scheme, *, barrier=None, endpoint=None, duration=1,
            protocol='tcp', streams=1, max_bytes=PAYLOAD, bandwidth_bps=None):
    api = Api(panel.root, panel.panel_port)
    api.cookies.update(panel.api.cookies)
    task = str(uuid.uuid4())
    req = dict(task_id=task, target_node_id=exit_node['id'], scheme=scheme,
               endpoint=endpoint or f'{TARGET}:{exit_node["ports"][scheme]}',
               duration_secs=duration, streams=streams, protocol=protocol, max_bytes=max_bytes)
    if bandwidth_bps is not None:
        req['bandwidth_bps'] = bandwidth_bps
    if barrier:
        barrier.wait()
    start = time.monotonic()
    event = api.call('POST', f"/nodes/{entry['id']}/diag-throughput", req, timeout=duration + 7)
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


def paced(panel, entry, exit_node, scheme):
    # A genuine fifteen-second, four-session test at a shared 1 Mibit/s.
    # The aggregate cap and delivered bytes are checked separately.
    time.sleep(5.1)
    budget = 1_048_576
    duration = 15 if scheme == 'tls' else 2
    event, elapsed = measure(panel, entry, exit_node, scheme, duration=duration,
                             streams=4, max_bytes=4 * 1024 * 1024, bandwidth_bps=budget)
    assert event['stage_state'] == 'completed' and not event.get('error'), event.get('error')
    assert duration - .15 <= elapsed <= duration + 5, elapsed
    assert event['seq'] >= duration + 1, event['seq']
    assert duration * budget * .95 / 8 <= event['bytes_transferred'] <= duration * budget // 8
    assert 0.9 <= event['throughput_mbps'] <= budget / 1e6, event['throughput_mbps']
    print(f'PASS {scheme} 4 streams, {elapsed:.3f}s, {event["bytes_transferred"]} bytes, '
          f'{event["throughput_mbps"]:.3f} Mbps, {event["seq"]-2} progress reports', flush=True)

    time.sleep(5.1)
    event, elapsed = measure(panel, entry, exit_node, scheme, duration=3, protocol='udp',
                             max_bytes=256*1024, bandwidth_bps=budget)
    assert event['stage_state'] == 'completed' and not event.get('error'), event.get('error')
    assert 1.95 <= elapsed <= 4, elapsed
    sent, received = event['packets_sent'], event['packets_received']
    assert sent == 256 and 0 < received <= sent
    assert event['bytes_transferred'] == received * 1024
    assert event['packet_loss_pct'] == (sent-received) * 100 / sent
    assert event['jitter_ms'] >= 0 and 0 < event['throughput_mbps'] <= budget / 1e6
    print(f'PASS {scheme} UDP received {received}/{sent}, {event["throughput_mbps"]:.3f} Mbps, '
          f'loss {event["packet_loss_pct"]:.3f}%, jitter {event["jitter_ms"]:.3f} ms', flush=True)
    time.sleep(5.1)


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
        paced(panel, entry, exit_node, scheme)
        assert panel.api.call('GET', f'/routes/{route}')['traffic_used_bytes'] == 0
        assert panel.echo.calls == before
        panel.verify(route, entry, path)
        panel.delete(route, entry)


def exercise_path(panel, entry, exit_node):
    first, second = [panel.setup_node(name) for name in ('relay-a', 'relay-b')]
    panel.group('relays', 'relay', [first, second])
    nodes = [entry, first, second, exit_node]
    for node in nodes:
        wait_until('enrolled relay with signed CRL', lambda: (node['state'] / 'crl-wire.json').is_file())
    stages = [(first, 'tls'), (second, 'wss'), (exit_node, 'tls')]
    from restore_fixture.diag_dns import NAME
    route = panel.make_route(stages, entry, target_host=NAME)
    panel.statuses(route, nodes)
    api = panel.api
    prefix = f"/nodes/{entry['id']}"
    req = dict(task_id=str(uuid.uuid4()), rule_id=route, target_host=NAME,
               target_port=panel.echo.port, probe_count=3, timeout_ms=3000, include_hops=True)
    api.call('POST', prefix + '/diag-segment', dict(req, target_port=panel.alloc()), 409)
    result = api.call('POST', prefix + '/diag-segment', req, timeout=22)
    segments = result['segments']
    assert result['completed'] and len(segments) == 4, result
    for index, node in enumerate(nodes):
        segment = segments[index]
        assert segment['from_node_id'] == node['id'] and segment['hop_index'] == index
        assert segment['reachable'] and segment['latency_ms'] > 0, segment
        if index < 3:
            assert segment['to_label'] == nodes[index+1]['id']
            assert segment['handshake_rtt_ms'] > 0
    assert panel.dns_answered.is_set() and segments[3]["dns_ms"] > 0, segments[3]
    print('PASS TCPing signed hops TLS/WSS/TLS, handshake ms',
          [s['handshake_rtt_ms'] for s in segments[:3]],
          'final DNS ms', segments[3]['dns_ms'], 'target TCP ms', segments[3]['latency_ms'], flush=True)
    matrix = api.call('GET', '/diag/links')
    assert len(matrix) == 3
    for link in matrix:
        assert link['samples'] == 1 and len(link['history']) == 1
        assert 0 < link['min_ms'] <= link['avg_ms'] <= link['max_ms']
        assert link['p95_ms'] == link['max_ms']
    print('PASS matrix contains three adjacent edges, destination excluded', flush=True)
    before = panel.echo.calls
    for protocol, streams in [('tcp', 1), ('tcp', 4), ('udp', 1)]:
        time.sleep(5.1)
        request = dict(task_id=str(uuid.uuid4()), rule_id=route, protocol=protocol,
                       duration_secs=3, streams=streams, max_bytes=256*1024, bandwidth_bps=1_048_576)
        event = api.call('POST', prefix + '/diag-throughput-path', request, timeout=10)
        assert event['stage_state'] == 'completed', event
        assert [(point['hop_index'], point['from_node_id'], point['to_label'], point['reachable'])
                for point in event['segments']] == [
                    (index, nodes[index]['id'], nodes[index+1]['id'], True) for index in range(3)
                ], event
        assert 0 < event['throughput_mbps'] <= request['bandwidth_bps'] / 1e6
        if protocol == 'tcp':
            assert event['bytes_transferred'] == request['max_bytes'], event
        else:
            assert event['packets_sent'] == 256 and 0 < event['packets_received'] <= 256, event
            assert event['bytes_transferred'] == event['packets_received'] * 1024, event
            assert event['packet_loss_pct'] == 100 * (256-event['packets_received']) / 256
        print(f'PASS 3-hop end-to-end {protocol} x{streams}, {event["bytes_transferred"]} bytes, '
              f'{event["throughput_mbps"]:.3f} Mbps, {event["packet_loss_pct"]:.3f}% loss, '
              f'{event["jitter_ms"]:.3f} ms jitter', flush=True)
    assert panel.echo.calls == before, 'speed test must not dial the business target'

    def unbilled():
        with closing(sqlite3.connect(f'file:{panel.root}/panel.db?mode=ro', uri=True)) as db:
            rows = db.execute("""
                SELECT n.name, SUM(d.diag_bytes), SUM(d.billed_bytes), SUM(d.raw_in_bytes),
                       SUM(d.raw_out_bytes), SUM(d.wire_rx_bytes), SUM(d.wire_tx_bytes)
                FROM traffic_delta d JOIN node n ON n.id=d.node_id
                WHERE d.route_id IN (?,?) GROUP BY n.name ORDER BY n.name
                """, (route, uuid.UUID(route).bytes)).fetchall()
        assert all(not any(row[2:]) for row in rows), rows
        return len(rows) == 4 and all(row[1] > 512*1024 for row in rows)

    wait_until('complete independent counters from all four nodes', unbilled, seconds=95)
    assert api.call('GET', f'/routes/{route}')['traffic_used_bytes'] == 0
    print('PASS all four agents reported diagnostic bytes with zero billed or wire traffic', flush=True)
    panel.verify(route, entry, stages)
    panel.delete(route, entry)


def exercise_listener(panel, entry, exit_node):
    api = panel.api
    prefix = f"/nodes/{entry['id']}"
    api.call("PATCH", prefix, {"listen_ips": [TARGET]})
    route = panel.make_route([(exit_node, "tls")], entry, listen_ip=TARGET)
    panel.statuses(route, [entry, exit_node])
    request = dict(task_id=str(uuid.uuid4()), rule_id=route)
    api.call("POST", f"/nodes/{exit_node['id']}/diag-listener", request, 409)
    api.call("POST", prefix + "/diag-listener", dict(request, rule_id=str(uuid.uuid4())), 409)
    reply = api.call("POST", prefix + "/diag-listener", request, timeout=8)
    assert reply["node_id"] == entry["id"] and reply["rule_id"] == route
    assert reply["checked_from_node_id"] == exit_node["id"]
    assert reply["listening"] and reply["reachable"] and reply["latency_ms"] > 0, reply
    print(f'PASS authenticated adjacent probe of a confirmed ingress, {reply["latency_ms"]:.3f} ms, '
          'unknown rule and reversed assignment rejected', flush=True)
    api.call("POST", prefix + "/diag-listener", dict(request, task_id=str(uuid.uuid4())), 409)
    print("PASS cooldown enforced at the checking agent", flush=True)
    panel.delete(route, entry)
