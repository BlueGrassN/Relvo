"""Observe same-epoch CRL refresh on real long-running mTLS nodes."""
import json
import time

from signed_tunnel_fixture.local import process_alive, wait_until
from signed_tunnel_fixture.outage import exchange, stream
from .backup import identity
from .certificate import DAY, leaf, target
from .certificate_replay import offline, settle, status
from .restore_crl import retire_third


def exercise(panel, entry, exit_node):
    nodes = (entry, exit_node)
    old = [leaf(n) for n in nodes]
    serial = retire_third(panel)
    _, epoch = identity(panel)
    reconnect = panel.options.case == 'certificate-refresh-reconnect'

    def saved(n):
        process_alive(n['process'], n['name'])
        return json.loads((n['state'] / 'crl-wire.json').read_text())

    wait_until('v1 installed on both agents', lambda: all(saved(n)['version'] == 1 for n in nodes))

    def issued():
        result = []
        for node in nodes:
            crl = saved(node)
            assert crl['epoch'] == epoch and crl['version'] == 1
            assert crl['revoked_serial_hex'] == [serial]
            result.append(crl['issued_at_unix'])
        return result

    initial = issued()
    assert all(abs(ts - time.time()) < 120 for ts in initial)
    print('PASS both running agents hold CRL v1 with one real retired serial', flush=True)
    start = time.monotonic()

    def sample(days, previous):
        # Leave two complete 30-second production heartbeats. Offsets never
        # advance monotonic timers. Still attempt the new flow on a stale list.
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            if min(issued()) > max(previous) and renewed():
                break
            time.sleep(0.5)
        current = issued()
        assert all(time.time() + days * DAY >= ts - 2 for ts in current)
        print(f'OBS +{days}d after {time.monotonic()-start:.2f}s real, CRL v1 issuance advances '
              f'{[now - then for now, then in zip(current, initial)]}', flush=True)
        return current

    def renewed():
        return all(leaf(n)[0] != previous and leaf(n)[1] > until + DAY
                   for n, (previous, until) in zip(nodes, old))

    with target(panel) as (listener, port):
        route = panel.make_route([(exit_node, 'tls')], entry, port)
        panel.statuses(route, nodes)
        with stream(panel.user_port, listener) as established:
            if reconnect:
                offline(panel, nodes)
                panel.offset(29 * DAY)
                assert all(time.time() + 29 * DAY < until for _, until in old)
                exchange(*established)
                with stream(panel.user_port, listener):
                    pass
                assert issued() == initial
                print('PASS +29d offline existing and new streams, unexpired leaves, old CRL v1', flush=True)
                panel.restart_panel()
                wait_until('both agents reconnected and renewed',
                           lambda: renewed() and all(status(panel, n) == 'online' for n in nodes), seconds=95)
                days, previous = 29, initial
            else:
                panel.offset(5 * DAY)
                fifth = sample(5, initial)
                assert renewed()
                exchange(*established)
                with stream(panel.user_port, listener):
                    pass
                print('PASS +5d both leaves renewed, existing and new streams transferred', flush=True)
                panel.offset(8 * DAY)
                days, previous = 8, fifth
            current = sample(days, previous)
            exchange(*established)
            print(f'PASS +{days}d retained stream transferred', flush=True)
            with stream(panel.user_port, listener):
                pass
            assert min(current) > max(previous)
            assert min(current) >= min(initial) + days * DAY
            if not reconnect:
                assert min(fifth) >= min(initial) + 5 * DAY
            print(f'PASS +{days}d new stream with 2/2 fresh CRLs v1, same epoch and revocation', flush=True)
        settle(panel, nodes, route, 5)
