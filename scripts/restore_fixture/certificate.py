"""Certificate rotation and revocation on real agents, with isolated wall time."""
from contextlib import contextmanager
import json
import socket
import ssl
import subprocess
import time

from signed_tunnel_fixture.local import LO, TARGET, process_alive, wait_until
from signed_tunnel_fixture.outage import exchange, stream

DAY = 86400


def leaf(node):
    pem = node['state'] / 'node.cert.pem'
    result = subprocess.check_output(['openssl', 'x509', '-noout', '-enddate', '-serial', '-in', pem],
                                     text=True, timeout=4)
    fields = dict(line.split('=', 1) for line in result.splitlines())
    return fields['serial'].lower(), ssl.cert_time_to_seconds(fields['notAfter'])


@contextmanager
def target(panel):
    assert socket.if_nameindex() == [(1, 'lo')]
    with socket.socket() as listener:
        listener.bind((LO, 0))
        port = listener.getsockname()[1]
        assert port not in panel.allocated and port != panel.echo.port
        subprocess.run(['nft', '-f', '-'], input=f"""
            add table ip relvo_recovery
            add chain ip relvo_recovery output {{ type nat hook output priority dstnat; }}
            add rule ip relvo_recovery output ip daddr {TARGET} tcp dport {port} dnat to {LO}
        """, text=True, check=True, timeout=4)
        listener.listen()
        listener.settimeout(4)
        yield listener, port


def exercise(panel, entry, exit_node):
    path = [(exit_node, 'tls')]
    nodes = [entry, exit_node]
    issued = [leaf(node) for node in nodes]
    assert all(abs(expiry - time.time() - 30 * DAY) < 120 for _, expiry in issued)
    with target(panel) as (listener, port):
        route = panel.make_route(path, entry, port)
        panel.statuses(route, nodes)
        with stream(panel.user_port, listener) as established:
            start = time.monotonic()
            panel.offset(2 * DAY)

            def renewed():
                exchange(*established)
                for node, (serial, expiry) in zip(nodes, issued):
                    process_alive(node['process'], node['name'])
                    new, until = leaf(node)
                    if new == serial or until <= expiry + DAY:
                        return False
                return True

            wait_until('both agents silent renewal on the real control channel', renewed, seconds=90)
            print(f'PASS two 30-day identities renewed after +2d, {time.monotonic() - start:.2f}s real', flush=True)
            panel.children.stop(panel.panel_process)
            expiry = max(leaf(node)[1] for node in nodes)
            assert 31 * DAY < expiry - time.time() < 33 * DAY
            for days in (3, 29, 31, 33, 35):
                panel.offset(days * DAY)
                for node in nodes:
                    process_alive(node['process'], node['name'])
                exchange(*established)
            assert time.time() + 35 * DAY > expiry
            print('PASS original stream exchanged fresh bytes offline beyond both renewed certificates (+35d)',
                  flush=True)


def revoke(panel, entry, exit_node):
    # The old control session is invalidated by the revocation itself.
    # Verify delivery independently to two still-authenticated peers.
    witness = panel.setup_node('witness')
    healthy = (exit_node, witness)

    def status(node):
        return panel.api.call('GET', f"/nodes/{node['id']}")['status']

    wait_until('three authenticated control sessions before revocation', lambda:
               (witness['state'] / 'crl-wire.json').is_file() and
               all(status(node) == 'online' for node in (entry, *healthy)))
    path = [(exit_node, 'tls')]
    route = panel.make_route(path, entry)
    panel.verify(route, entry, path)
    serial, _ = leaf(entry)
    start = time.monotonic()
    ack = panel.api.call('POST', f"/nodes/{entry['id']}/cert-revoke", dict(serial_hex=serial))
    assert ack['pushed'] and ack['serial_hex'] == serial

    def revoked(node):
        body = json.loads((node['state'] / 'crl-wire.json').read_text())
        return body['version'] >= ack['version'] and serial in body['revoked_serial_hex']

    try:
        wait_until('both authorized agents verify the signed revocation', lambda:
                   all(revoked(node) for node in healthy) and status(entry) == 'offline', seconds=5)
    except AssertionError:
        print('revoke timeout, healthy peers received', [revoked(n) for n in healthy],
              'entry status', status(entry), 'same serial revoked', leaf(entry)[0] == serial, flush=True)
        raise
    print(f'PASS signed CRL version {ack["version"]} reached 2/2 authorized agents and the revoked '
          f'control session closed in {time.monotonic() - start:.3f}s', flush=True)
    process_alive(entry['process'], entry['name'])
    before = panel.echo.calls
    for _ in range(3):
        try:
            assert not panel.echo.probe(panel.user_port)
        except (ConnectionError, TimeoutError):
            pass
        time.sleep(.2)
    assert panel.echo.calls == before
    print('PASS 0/3 new challenges reached the target after revocation', flush=True)

    # A revoked node must not return on reconnect, even from its previous
    # state directory. Observe actual failed control dials without emitting
    # the debug log or any credentials into the acceptance report.
    panel.children.stop(entry['process'])
    log = panel.root / (entry['name'] + '.log')
    offset = log.stat().st_size
    inherited = panel.children.environment
    panel.children.environment = lambda: dict(inherited(), RUST_LOG='relvo_agent::conn::run=debug,warn')
    try:
        panel.start_node(entry)
    finally:
        panel.children.environment = inherited

    def retried():
        process_alive(entry['process'], entry['name'])
        assert status(entry) == 'offline'
        return log.read_bytes()[offset:].count(b'control dial failed; failing over') >= 2

    wait_until('revoked identity rejected twice on fresh control connections', retried, seconds=12)
    assert all(status(node) == 'online' and revoked(node) for node in healthy)
    assert panel.echo.calls == before
    print('PASS revoked identity stayed offline across 2 reconnect attempts, 2/2 healthy peers online',
          flush=True)
