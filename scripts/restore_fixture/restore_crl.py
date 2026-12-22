"""Observe non-zero CRL generations after native backup activation."""
import base64
import json
import secrets
import time

from signed_tunnel_fixture.local import wait_until
from .backup import blank, identity
from .certificate import leaf
from .certificate_replay import pending, status


def retire_third(panel):
    retired = panel.setup_node('retired')
    wait_until('three authenticated control sessions', lambda: status(panel, retired) == 'online')
    panel.children.stop(retired['process'])
    serial, _ = leaf(retired)
    ack = panel.api.call('POST', '/nodes/' + retired['id'] + '/cert-revoke', dict(serial_hex=serial))
    assert ack['version'] == 1 and ack['serial_hex'] == serial
    return serial


def exercise(panel, entry, exit_node):
    nodes = (entry, exit_node)
    serial = retire_third(panel)
    original_key, original_epoch = identity(panel)

    def current(n, epoch):
        crl = n['state'] / 'crl-wire.json'
        if not crl.is_file():
            return False
        body = json.loads(crl.read_text())
        return (body['version'] == 1 and body['epoch'] == epoch and serial in body['revoked_serial_hex'])

    wait_until('two signed CRLs under original epoch', lambda: all(current(n, original_epoch) for n in nodes))
    before = max(json.loads((n['state'] / 'crl-wire.json').read_text())['issued_at_unix'] for n in nodes)
    path = [(exit_node, 'tls')]
    route = panel.make_route(path, entry)
    panel.statuses(route, nodes)
    password = secrets.token_urlsafe(32)
    bundle = panel.api.call('POST', '/backup/export', dict(passphrase=password), timeout=120)
    print('PASS same two identities with CRL v1 and a real third serial retired before backup', flush=True)
    for n in nodes:
        panel.children.stop(n['process'])
        assert pending(n['state']) == 0
    blank(panel, 'crl')
    request = dict(bundle_base64=base64.b64encode(bundle).decode(), passphrase=password)
    checked = panel.api.call('POST', '/backup/restore/validate', request, timeout=120)
    assert checked['ca_verified']
    staged = panel.api.call('POST', '/backup/restore/stage', request, timeout=120)
    assert staged['restart_required'] and staged['validation']['ca_verified']
    panel.children.stop(panel.panel_process)
    wait_until('next issuance second', lambda: int(time.time()) > before)
    panel.restart_panel()
    current_key, epoch = identity(panel)
    assert current_key == original_key and epoch and epoch != original_epoch
    for n in nodes:
        panel.start_node(n)
    wait_until('two reauthenticated', lambda: all(status(panel, n) == 'online' for n in nodes))
    panel.verify(route, entry, path)
    wait_until('same-version list signed under restored epoch',
               lambda: all(current(n, epoch) for n in nodes), seconds=20)
    refreshed = [json.loads((n['state'] / 'crl-wire.json').read_text())['issued_at_unix'] for n in nodes]
    assert min(refreshed) > before
    print('PASS 2/2 nodes accepted CRL v1 under the restored epoch, preserving the revocation and advancing issuance',
          flush=True)
