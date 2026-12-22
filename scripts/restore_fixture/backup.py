"""Collect encrypted backups via three local protocol receivers and restore each."""
import base64
import contextlib
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import secrets
import sqlite3
import threading

from signed_tunnel_fixture.local import ADMIN, LO, owned_listeners, process_alive, wait_until


class Sink(BaseHTTPRequestHandler):
    # Never log Telegram's token-bearing URL or request credentials.
    def log_message(self, *_args):
        pass

    def check_signature(self, auth):
        stamp = self.headers['x-amz-date']
        signed = 'host;x-amz-content-sha256;x-amz-date'
        headers = ''.join(f'{name}:{self.headers[name]}\n' for name in signed.split(';'))
        request = '\n'.join(['PUT', self.path, '', headers, signed, self.headers['x-amz-content-sha256']])
        scope = f'{stamp[:8]}/us-east-1/s3/aws4_request'
        data = '\n'.join(['AWS4-HMAC-SHA256', stamp, scope, hashlib.sha256(request.encode()).hexdigest()])
        key = ('AWS4' + self.server.token).encode()
        for part in scope.split('/'):
            key = hmac.digest(key, part.encode(), 'sha256')
        signature = hmac.digest(key, data.encode(), 'sha256').hex()
        expected = f'AWS4-HMAC-SHA256 Credential=fixture/{scope}, SignedHeaders={signed}, Signature={signature}'
        assert hmac.compare_digest(auth, expected)

    def do_POST(self):
        self.receive('telegram')

    def do_PUT(self):
        self.receive('s3' if self.path.startswith('/backups/') else 'webdav')

    def receive(self, kind):
        self.connection.settimeout(10)
        size = int(self.headers['Content-Length'])
        assert 0 < size < 70 * 1024 * 1024
        body = self.rfile.read(size)
        assert len(body) == size
        auth = self.headers.get('Authorization', '')
        if kind == 'telegram':
            assert self.path == '/bot' + self.server.token + '/sendDocument'
            boundary = self.headers['Content-Type'].split('boundary=', 1)[1].encode()
            document, = [part for part in body.split(b'--' + boundary) if b'name="document"' in part]
            header, body = document.split(b'\r\n\r\n', 1)
            assert b'.rvbk"' in header and body.endswith(b'\r\n')
            body = body[:-2]
        elif kind == 's3':
            assert self.path.endswith('.rvbk') and auth.startswith('AWS4-HMAC-SHA256 ')
            assert self.headers['x-amz-content-sha256'] == hashlib.sha256(body).hexdigest()
            self.check_signature(auth)
        else:
            assert self.path.startswith('/dav/') and self.path.endswith('.rvbk')
            assert auth == 'Basic ' + base64.b64encode(('user:' + self.server.token).encode()).decode()
        assert len(body) > 512 and self.server.token.encode() not in body
        assert kind not in self.server.bundles
        self.server.bundles[kind] = body
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"ok":true}')


def scheduled(panel, receiver):
    wait_until('restored scheduler delivered to all three receivers',
               lambda: len(receiver.bundles) == 3, seconds=150)
    assert len(set(receiver.bundles.values())) == 1
    def complete():
        status = panel.api.call('GET', '/backup/config').get('last_run')
        return status and status['outcome'] == 'completed' and not status['failed_sinks'] and (
            set(status['pushed']) == {'telegram', 's3', 'webdav'})
    wait_until('scheduled run committed', complete)
    receiver.bundles.clear()


@contextlib.contextmanager
def collect(panel, password):
    with HTTPServer((LO, 0), Sink) as receiver:
        token = receiver.token = secrets.token_hex(24)
        receiver.bundles = {}
        base = f'http://{LO}:{receiver.server_port}'
        config = dict(
            scheduler=dict(interval_secs=86400, run_on_start=True, keep_last=1),
            passphrase=password,
            telegram=dict(enabled=True, api_base=base, bot_token=token, chat_id='fixture'),
            s3=dict(enabled=True, endpoint=base, bucket='backups', path_style=True, region='us-east-1',
                    access_key_id='fixture', secret_access_key=token),
            webdav=dict(enabled=True, base_url=base + '/dav', username='user', password=token, allow_http=True))
        panel.api.call('PUT', '/backup/config', config, timeout=90)
        worker = threading.Thread(target=receiver.serve_forever, daemon=True)
        worker.start()
        try:
            scheduled(panel, receiver)
            for sink in ('telegram', 's3', 'webdav'):
                sent = panel.api.call('POST', '/backup/push', dict(sink=sink), timeout=120)
                assert sent['pushed'] and sink in receiver.bundles
                print(f'PASS {sink} received an encrypted backup on the loopback fixture', flush=True)
            archives = receiver.bundles
            receiver.bundles = {}
            assert len(set(archives.values())) == 3
            yield archives, receiver
        finally:
            receiver.shutdown()
            worker.join(5)


def identity(panel):
    with contextlib.closing(sqlite3.connect(f'file:{panel.root}/panel.db?mode=ro', uri=True)) as db:
        return db.execute('SELECT panel_pubkey_hex, cluster_epoch FROM ca_store '
                          'WHERE ca_store.id=1').fetchone()


def blank(panel, sink):
    panel.children.stop(panel.panel_process)
    # Move only this fixture's disposable files out of the active instance.
    archive = panel.root / ('old-' + sink)
    archive.mkdir()
    for file in [*panel.root.glob('panel.db*'), panel.root / 'private']:
        file.rename(archive / file.name)
    password = secrets.token_urlsafe(32)
    init = panel.root / 'blank-init'
    init.write_text(password)
    process = panel.panel_process = panel.children.run('empty-panel', [
        panel.options.panel, 'serve', '--config', panel.root / 'panel.toml', '--init-token-file', init])
    panel.api.cookies.clear()
    wait_until('fresh empty panel', lambda: process_alive(process, 'fresh panel') and
               panel.api.call('POST', '/auth/login', dict(email=ADMIN, password=password)))
    assert panel.api.call('GET', '/routes')['total'] == 0
    assert identity(panel)[0] != panel.public_key


def exercise(panel, entry, exit_node):
    path = [(exit_node, 'tls')]
    route = panel.make_route(path, entry)
    panel.verify(route, entry, path)
    password = secrets.token_urlsafe(32)
    from restore_fixture.billing import ledger
    charged = wait_until('committed nonzero ingress charge',
                         lambda: sum(row[-1] for row in ledger(panel, route)), seconds=90)
    with collect(panel, password) as (archives, receiver):
        restore_each(panel, entry, path, route, archives, receiver, password, charged)


def restore_each(panel, entry, path, route, archives, receiver, password, charged):
    from restore_fixture.billing import ledger
    master = panel.root / 'private' / 'ca_master.key'
    masters = {hashlib.sha256(master.read_bytes()).digest()}
    original, epoch = identity(panel)
    epochs = {epoch}
    for sink, bundle in archives.items():
        # Neither stale listeners nor a pre-restore route can satisfy the probe.
        panel.delete(route, entry)
        for node in panel.nodes.values():
            panel.children.stop(node['process'])
        blank(panel, sink)
        request = dict(bundle_base64=base64.b64encode(bundle).decode(), passphrase=password)
        checked = panel.api.call('POST', '/backup/restore/validate', request, timeout=120)
        assert checked['ca_verified']
        staged = panel.api.call('POST', '/backup/restore/stage', request, timeout=120)
        assert staged['restart_required'] and staged['validation']['ca_verified']
        panel.children.stop(panel.panel_process)
        panel.restart_panel()
        key, epoch = identity(panel)
        assert key == original and epoch and epoch not in epochs
        epochs.add(epoch)
        fingerprint = hashlib.sha256(master.read_bytes()).digest()
        assert fingerprint not in masters
        masters.add(fingerprint)
        assert sum(row[-1] for row in ledger(panel, route)) == charged
        for node in panel.nodes.values():
            panel.start_node(node)
        wait_until('recovered listener on existing agent identity',
                   lambda: panel.user_port in owned_listeners(entry['process']), seconds=50)
        for node in panel.nodes.values():
            signed_crl = node['state'] / 'crl-wire.json'
            wait_until('agent accepted the restored signed epoch',
                       lambda: signed_crl.exists() and json.loads(signed_crl.read_text())['epoch'] == epoch)
        panel.verify(route, entry, path)
        scheduled(panel, receiver)
        print(f'PASS {sink} preserved {charged} billed bytes and rescheduled all three sinks under a fresh master', flush=True)
        print(f'PASS {sink} restored into an empty installation, new epoch and original node identities', flush=True)
