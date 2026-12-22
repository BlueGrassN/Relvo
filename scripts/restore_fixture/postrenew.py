"""A restored signing ledger must reject post-snapshot leaves until authorized re-enrollment."""
import base64
from contextlib import closing
import json
import secrets
import shutil
import sqlite3
import subprocess

from signed_tunnel_fixture.local import wait_until
from .backup import blank, identity
from .certificate import DAY, leaf
from .certificate_replay import event_count, pending, settle, status


def issued(panel):
    with closing(sqlite3.connect(f'file:{panel.root}/panel.db?mode=ro', uri=True)) as db:
        row, = db.execute('SELECT issued_serials_json FROM ca_store WHERE id=1').fetchone()
    return set(json.loads(row))


def exercise(panel, entry, exit_node):
    nodes = (entry, exit_node)
    # A third registered node stays offline and keeps its archived credential.
    witness = panel.setup_node('witness')
    witness_crl = witness['state'] / 'crl-wire.json'
    wait_until('witness authenticated', lambda:
               status(panel, witness) == 'online' and witness_crl.is_file())
    panel.children.stop(witness['process'])
    witness_serial, _ = leaf(witness)
    path = [(exit_node, 'tls')]
    route = panel.make_route(path, entry)
    panel.verify(route, entry, path)
    baseline_ledger = settle(panel, nodes, route, 1)
    original_key, original_epoch = identity(panel)
    assert json.loads(witness_crl.read_text())['epoch'] == original_epoch
    initial = [leaf(n) for n in nodes]
    assert all(s in issued(panel) for s, _ in initial)
    assert witness_serial in issued(panel)
    password = secrets.token_urlsafe(32)
    bundle = panel.api.call('POST', '/backup/export', dict(passphrase=password), timeout=120)
    assert len(bundle) > 512
    print('PASS encrypted panel backup before the next issuance, 3/3 serials recorded', flush=True)
    panel.offset(2 * DAY)

    def renewed():
        return all(leaf(n)[0] != s and leaf(n)[1] > expiry + DAY
                   for n, (s, expiry) in zip(nodes, initial))

    wait_until('both original agents renewed in place', renewed, seconds=95)
    latest = [leaf(n)[0] for n in nodes]
    assert all(s in issued(panel) for s in latest)
    print('PASS +2d both new serials registered by the original panel', flush=True)
    for n in nodes:
        panel.children.stop(n['process'])
        assert pending(n['state']) == 0
    blank(panel, 'renewed')
    request = dict(bundle_base64=base64.b64encode(bundle).decode(), passphrase=password)
    checked = panel.api.call('POST', '/backup/restore/validate', request, timeout=120)
    assert checked['ca_verified']
    staged = panel.api.call('POST', '/backup/restore/stage', request, timeout=120)
    assert staged['restart_required'] and staged['validation']['ca_verified']
    panel.children.stop(panel.panel_process)
    panel.restart_panel()
    current_key, epoch = identity(panel)
    assert current_key == original_key and epoch and epoch != original_epoch
    assert all(s in issued(panel) for s, _ in initial)
    assert all(s not in issued(panel) for s in latest)
    assert witness_serial in issued(panel)
    print('PASS blank restore has original signing key, a new epoch and 3/3 archived serials', flush=True)
    assert settle(panel, nodes, route, 1) == baseline_ledger
    assert leaf(witness)[0] == witness_serial
    panel.start_node(witness)

    def current():
        return status(panel, witness) == 'online' and json.loads(witness_crl.read_text())['epoch'] == epoch

    wait_until('archived leaf accepted and signed epoch refreshed', current, seconds=50)
    print('PASS registered witness reconnected without operator enrollment', flush=True)
    marker = b'control dial failed; failing over'
    baseline = [event_count(panel, n, marker) for n in nodes]
    for n in nodes:
        panel.start_node(n)

    def rejected():
        assert current()
        assert all(status(panel, n) == 'offline' for n in nodes)
        return all(event_count(panel, n, marker) >= before + 2 for n, before in zip(nodes, baseline))

    wait_until('post-archive leaves refused on two fresh connections each', rejected, seconds=30)
    assert [leaf(n)[0] for n in nodes] == latest
    attempts = [event_count(panel, n, marker) - count for n, count in zip(nodes, baseline)]
    print(f'PASS unknown post-backup leaves refused on {attempts} fresh dials while witness online', flush=True)
    recover(panel, nodes, initial, latest, epoch)
    panel.verify(route, entry, path)
    settle(panel, nodes, route, 2)
    print('PASS operator re-enrolled 2/2 original node IDs, new signed epoch and original route passed', flush=True)


def recover(panel, nodes, initial, latest, epoch):
    retired = {s for s, _ in initial} | set(latest)
    assert len(retired) == 4
    for n, (original, _), renewed in zip(nodes, initial, latest):
        panel.children.stop(n['process'])
        for serial in (original, renewed):
            result = panel.api.call('POST', '/nodes/' + n['id'] + '/cert-revoke', dict(serial_hex=serial))
            assert result['serial_hex'] == serial
        state = n['state']
        assert pending(state) == 0
        quarantine = state.with_name('quarantine')
        state.rename(quarantine)
        data = panel.api.call('POST', '/nodes/' + n['id'] + '/enroll-token', {}, 201)
        subprocess.run([panel.options.agent, 'enroll', '--config', n['config'], '--token-stdin'],
                       cwd=state.parent, env=panel.children.environment(), input=data['token'] + '\n',
                       text=True, capture_output=True, timeout=40, check=True)
        assert (state / 'node_id.txt').read_text().strip() == n['id']
        assert (quarantine / 'node_id.txt').read_text().strip() == n['id']
        # Keep the original delivery sequence even when all entries are acknowledged.
        assert not (state / 'traffic.wal').exists()
        shutil.copyfile(quarantine / 'traffic.wal', state / 'traffic.wal')
        assert (state / 'traffic.wal').read_bytes() == (quarantine / 'traffic.wal').read_bytes()
        assert leaf(n)[0] not in retired and leaf(n)[0] in issued(panel)
    for n in nodes:
        panel.start_node(n)

    def accepted(n):
        crl = n['state'] / 'crl-wire.json'
        if status(panel, n) != 'online' or not crl.exists():
            return False
        data = json.loads(crl.read_text())
        return data['epoch'] == epoch and retired.issubset(data['revoked_serial_hex'])

    wait_until('two new credentials online with all four retired serials', lambda: all(accepted(n) for n in nodes))
    print('PASS both agents verified current revocation lists with 4/4 retired serials', flush=True)
