"""Offline accounting, certificate deadlines, authenticated recovery and revocation."""
from contextlib import closing
import hashlib
import json
import select
import shutil
import socket
import sqlite3
import subprocess
import time
from uuid import UUID

from signed_tunnel_fixture.local import LO, process_alive, wait_until
from signed_tunnel_fixture.outage import DOWN, UP, exchange, stream, totals
from .certificate import DAY, leaf, revoke, target


def trace_control(panel):
    inherited = panel.children.environment
    panel.children.environment = lambda: dict(
        inherited(), RUST_LOG='relvo_agent::conn::run=debug,relvo_agent=info,warn')


def event_count(panel, node, marker):
    return (panel.root / (node['name'] + '.log')).read_bytes().count(marker)


def pending(state):
    """Count complete delivery slots using the agent's append-only frame format.

    A batch or packed page occupies one slot until a unique persisted ACK.
    Incomplete appends while sampling are retried. A matching count alone
    never proves delivery; the independent ledger check below is mandatory.
    """
    content = (state / 'traffic.wal').read_bytes()
    pos = issued = 0
    acknowledged, sent = set(), set()
    while pos < len(content):
        if len(content) - pos < 4:
            return None
        size = int.from_bytes(content[pos:pos+4], 'big')
        end = pos + 4 + size
        assert 0 < size <= 16 * 1024 * 1024
        if end + 16 > len(content):
            return None
        body = content[pos+4:end]
        assert hashlib.sha256(body).digest()[:16] == content[end:end+16]
        pos = end + 16
        if body[0] in (1, 5):
            issued += 1
        else:
            assert body[0] in (2, 3, 4) and size == 9
            seq = int.from_bytes(body[1:], 'big')
            if body[0] == 3:
                sent.add(seq)
            elif body[0] == 4:
                assert seq in sent and seq not in acknowledged
                acknowledged.add(seq)
    assert len(acknowledged) <= issued
    return issued - len(acknowledged)


def offline(panel, nodes):
    notice = b'offline flush persisted traffic WAL'
    old = [event_count(panel, n, notice) for n in nodes]
    panel.children.stop(panel.panel_process)
    assert panel.panel_process.poll() is not None
    wait_until('both agents observed the disconnect before advancing wall time',
               lambda: all(event_count(panel, n, notice) > prev for n, prev in zip(nodes, old)))


def status(panel, node):
    process_alive(node['process'], node['name'])
    return panel.api.call('GET', '/nodes/' + node['id'])['status']


def rejected(port, listener):
    with socket.create_connection((LO, port), timeout=5) as client:
        client.sendall(b'expected refusal')
        try:
            assert not client.recv(1)
        except ConnectionResetError:
            pass
    assert not select.select([listener], [], [], .1)[0], 'unexpected connection at the target'


def restore_journal(archive, destination, expected):
    # A new key is normal after authorized re-enrollment. Never attach a
    # different node's WAL, even if both nodes belong to this panel.
    for folder in (archive, destination):
        if (folder / 'node_id.txt').read_text().strip() != expected:
            raise ValueError('node mismatch')
    assert not (destination / 'traffic.wal').exists()
    src, dst = archive / 'traffic.wal', destination / 'traffic.wal'
    shutil.copyfile(src, dst)
    assert src.read_bytes() == dst.read_bytes() and pending(destination) > 0


def reenroll(panel, nodes, issued):
    archives = []
    for node, (serial, _) in zip(nodes, issued):
        panel.children.stop(node['process'])
        # The old credentials must be explicitly retired even though they
        # have already expired. With all agents offline there is no push.
        ack = panel.api.call('POST', '/nodes/' + node['id'] + '/cert-revoke',
                             dict(serial_hex=serial))
        assert ack['serial_hex'] == serial
        state = node['state']
        archive = state.with_name('archived')
        state.rename(archive)
        archives.append(archive)
        assert pending(archive) > 0
        data = panel.api.call('POST', '/nodes/' + node['id'] + '/enroll-token', {}, 201)
        subprocess.run([panel.options.agent, 'enroll', '--config', node['config'], '--token-stdin'],
                       cwd=state.parent, env=panel.children.environment(), input=data['token'] + '\n',
                       text=True, capture_output=True, timeout=40, check=True)
        assert (state / 'node_id.txt').read_text().strip() == node['id']
    for i, (node, archive) in enumerate(zip(nodes, archives)):
        try:
            restore_journal(archives[1-i], node['state'], node['id'])
        except ValueError as error:
            assert str(error) == 'node mismatch'
        else:
            raise AssertionError('unexpected cross-node journal import')
        restore_journal(archive, node['state'], node['id'])
        assert leaf(node)[0] != issued[i][0]
        panel.start_node(node)
    print('PASS same panel and both node UUIDs re-enrolled, unchanged journals restored; '
          'local import guard rejected 2/2 mismatched UUIDs', flush=True)


def settle(panel, nodes, route, exchanges):
    up, down = exchanges * UP, exchanges * DOWN
    billed = up + down
    expected = {'ingress': ('ingress', up, down, billed, billed),
                'egress': ('egress', 0, 0, billed, billed)}

    def exact():
        rows = totals(panel.root, route)
        measured = {name: (role, *values) for name, role, _, *values in rows}
        if len(rows) != 2 or measured != expected:
            return False
        if any(pending(n['state']) != 0 for n in nodes):
            return False
        return rows

    try:
        rows = wait_until('exact ingress bytes, both wire legs and persisted ACKs', exact, seconds=55)
    except AssertionError:
        print('observed ledger', totals(panel.root, route), 'pending',
              [pending(n['state']) for n in nodes], flush=True)
        raise
    with closing(sqlite3.connect(f'file:{panel.root}/panel.db?mode=ro', uri=True)) as db:
        value, = db.execute('SELECT traffic_used_bytes FROM route WHERE id IN (?,?)',
                            (route, UUID(route).bytes)).fetchone()
        assert value == billed, (value, billed)
        identities = db.execute(
            'SELECT DISTINCT node_id FROM traffic_delta WHERE route_id IN (?,?)',
            (route, UUID(route).bytes)).fetchall()
        assert {UUID(bytes=i) if isinstance(i, bytes) else UUID(i) for i, in identities} == {
            UUID(n['id']) for n in nodes
        }
    print(f'PASS {exchanges} exchanges rx={up} tx={down}, billed={billed}, '
          'each node wire rx=tx equals billed, both WAL pending=0', flush=True)
    return rows


def exercise(panel, entry, exit_node):
    expired = panel.options.case == 'certificate-expired'
    nodes = [entry, exit_node]
    issued = [leaf(n) for n in nodes]
    assert all(abs(expiry - time.time() - 30 * DAY) < 120 for _, expiry in issued)
    with target(panel) as (listener, port):
        route = panel.make_route([(exit_node, 'tls')], entry, port)
        panel.statuses(route, nodes)
        with stream(panel.user_port, listener) as established:
            offline(panel, nodes)
            before = totals(panel.root, route)
            days = 35 if expired else 29
            panel.offset(days * DAY)
            exchange(*established)
            assert all((time.time() + days * DAY > until) == expired for _, until in issued)
            if panel.options.case == 'certificate-capped':
                rejected(panel.user_port, listener)
                exchange(*established)
                print('PASS max_offline_secs=600 enforced at +29d with both leaves still valid; '
                      'original stream retained', flush=True)
                return
            if expired:
                rejected(panel.user_port, listener)
            else:
                with stream(panel.user_port, listener):
                    pass
            time.sleep(11)  # Cross one full production sampler interval.
            backlog = [pending(n['state']) for n in nodes]
            assert all(n and n > 0 for n in backlog) and totals(panel.root, route) == before
            print(f'PASS +{days}d original stream alive, new stream '
                  f'{"refused" if expired else "accepted"}, WAL pending={backlog}', flush=True)
            started = time.monotonic()
            panel.restart_panel()
            if expired:
                marker = b'control dial failed; failing over'
                offsets = [event_count(panel, n, marker) for n in nodes]

                def refused():
                    assert all(status(panel, n) == 'offline' for n in nodes)
                    assert [leaf(n) for n in nodes] == issued
                    return all(event_count(panel, n, marker) >= base + 2 for n, base in zip(nodes, offsets))

                wait_until('both expired identities refused on two fresh control dials', refused, seconds=110)
                exchange(*established)
                assert totals(panel.root, route) == before
                print('PASS two expired identities failed to reconnect, no renewal and no settlement; '
                      'original stream still transferred data', flush=True)
            else:
                def renewed():
                    return all(status(panel, n) == 'online' and leaf(n)[0] != old
                               and leaf(n)[1] > until + 28 * DAY
                               for n, (old, until) in zip(nodes, issued))

                wait_until('both valid identities reconnected and renewed', renewed, seconds=95)
                print(f'PASS 2/2 WSS reconnect and online renewal in {time.monotonic()-started:.2f}s',
                      flush=True)
                panel.offset(30 * DAY + 180)
                assert all(old < time.time() + 30 * DAY + 180 < leaf(node)[1]
                           for node, (_, old) in zip(nodes, issued))
                exchange(*established)
                with stream(panel.user_port, listener):
                    pass
                print('PASS original and new streams after both previous identities expired; no restart',
                      flush=True)
        if expired:
            reenroll(panel, nodes, issued)
        wait_until('both reconnected', lambda: all(status(panel, n) == 'online' for n in nodes))
        panel.statuses(route, nodes)
        if expired:
            old = {serial for serial, _ in issued}

            def both_retired(node):
                crl = json.loads((node['state'] / 'crl-wire.json').read_text())
                return old.issubset(crl['revoked_serial_hex'])

            wait_until('both re-enrolled nodes observed both retired certificates',
                       lambda: all(both_retired(n) for n in nodes))
            print('PASS both old certificates revoked and confirmed by both new sessions', flush=True)
        count = 3 if expired else 5
        original = settle(panel, nodes, route, count)
        for n in nodes:
            panel.children.stop(n['process'])
            assert pending(n['state']) == 0
            panel.start_node(n)
        wait_until('both restarted', lambda: all(status(panel, n) == 'online' for n in nodes))
        panel.statuses(route, nodes)
        assert settle(panel, nodes, route, count) == original
        with stream(panel.user_port, listener):
            pass
        final = settle(panel, nodes, route, count + 1)
        if not expired:
            # At +30d 180s the first renewal itself is more than one day
            # old. A second renewal can replace the on-disk leaf while the
            # live WSS session still owns its original handshake serial.
            # Reconnect with the latest pair before testing serial revocation.
            wait_until('both fresh certificates outside the renewal window',
                       lambda: all(leaf(n)[1] > time.time() + 59 * DAY + 180 for n in nodes),
                       seconds=90)
            latest = [leaf(n) for n in nodes]
            offline(panel, nodes)
            panel.restart_panel()
            wait_until('freshly authenticated WSS sessions for both current certificates',
                       lambda: all(status(panel, n) == 'online' for n in nodes), seconds=85)
            panel.statuses(route, nodes)
            assert [leaf(n) for n in nodes] == latest
            assert settle(panel, nodes, route, count + 1) == final
            print('PASS both agents authenticated again with the latest certificate pair', flush=True)
        panel.delete(route, entry)
    revoke(panel, entry, exit_node)
