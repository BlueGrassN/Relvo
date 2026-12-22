"""Exercise saved alert targets using the real panel and only a private lo."""
import contextlib
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import subprocess
import threading


HOST = 'left.sni.test'  # Included in the fixture's short-lived HTTPS certificate.


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # The Telegram API path carries a process-local test token.

    def do_POST(self):
        assert self.client_address[0] == self.server.server_address[0]
        size = int(self.headers['content-length'])
        assert 0 < size < 4096
        data = json.loads(self.rfile.read(size))
        if self.path == '/webhook':
            assert self.headers.get('Authorization') == 'Bearer ' + self.server.bearer
            if data['event_type'] == 'alert.test':
                assert data['message'] == 'Notification channel test'
            else:
                assert data['message'].startswith(data['event_type'] + '\n')
                assert all(value not in data['message'] for value in (self.server.bearer, self.server.token, HOST))
            self.server.hook.append(data)
            status = 503 if len(self.server.hook) == 1 else 200
        else:
            assert self.path == '/bot' + self.server.token + '/sendMessage'
            assert 'Authorization' not in self.headers
            assert data == {'chat_id': 'test-chat', 'text': 'Relvo alert test\nNotification channel test'}
            self.server.telegram.append(data)
            status = 200
        # Delimit the JSON acknowledgement independently of TLS shutdown.
        reply = b'{"ok":true}' if status == 200 else b'{"ok":false}'
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


class PlainRelay(socketserver.StreamRequestHandler):
    """No STARTTLS offered. The panel must refuse to submit any mail."""
    def handle(self):
        self.connection.settimeout(5)
        self.wfile.write(b'220 test-relay ESMTP\r\n')
        self.server.commands.append(self.rfile.readline(1024))
        self.wfile.write(b'250 test-relay\r\n')
        line = self.rfile.readline(1024)
        if line:
            self.server.commands.append(line)
            self.wfile.write(b'221 bye\r\n')


def exercise(panel):
    if os.getpid() != 1 or socket.if_nameindex() != [(1, 'lo')]:
        raise RuntimeError('requires the isolated restore launcher and lo only')
    if any('shared:' in row for row in Path('/proc/self/mountinfo').read_text().splitlines()):
        raise RuntimeError('requires private mount propagation')
    # The normal address policy rejects loopback and documentation prefixes.
    # This alias exists only on lo, with no gateway or external interface.
    alias = '11.0.0.41'
    subprocess.run(['ip', 'address', 'add', alias + '/32', 'dev', 'lo'], check=True)
    hosts = panel.root / 'hosts'
    hosts.write_text(f'127.0.0.1 localhost\n{alias} {HOST}\n')
    subprocess.run(['mount', '--bind', str(hosts), '/etc/hosts'], check=True)
    assert socket.gethostbyname(HOST) == alias
    with http.server.HTTPServer((alias, 0), Receiver) as receiver, socketserver.TCPServer((alias, 0), PlainRelay) as relay:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(panel.root / 'https.pem', panel.root / 'https.key')
        receiver.socket = context.wrap_socket(receiver.socket, server_side=True)
        receiver.hook, receiver.telegram, relay.commands = [], [], []
        receiver.bearer, receiver.token = secrets.token_hex(16), secrets.token_hex(16)
        os.environ.update(RELVO_ALERT_TG_BOT_TOKEN=receiver.token, RELVO_ALERT_WEBHOOK_SECRET=receiver.bearer)
        try:
            panel.panel()
        finally:
            os.environ.pop('RELVO_ALERT_WEBHOOK_SECRET')
            os.environ.pop('RELVO_ALERT_TG_BOT_TOKEN')
        with contextlib.ExitStack() as cleanup:
            for server in (receiver, relay):
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                cleanup.callback(worker.join, 5)
                cleanup.callback(server.shutdown)
            verify(panel.api, receiver, relay)
            operational(panel, receiver)


def verify(api, receiver, relay):
    base = f'https://{HOST}:{receiver.server_port}'
    api.call('PUT', '/auth/security-settings', dict(
        alert_tg_enabled=True, alert_tg_api_base=base, alert_tg_chat_id='test-chat',
        alert_webhook_enabled=True, alert_webhook_url=base + '/webhook',
        alert_smtp_enabled=True, alert_smtp_host=HOST, alert_smtp_port=relay.server_address[1],
        alert_smtp_from='sender@example.test', alert_smtp_to='recipient@example.test',
    ))
    results = {}
    for channel in ('telegram', 'webhook', 'smtp'):
        result = api.call('POST', '/auth/alerts/test', {'channel': channel}, timeout=25)
        assert result['channel'] == channel
        assert result['status'] == ('failed' if channel == 'smtp' else 'accepted'), channel
        results[channel] = result
        api.call('POST', '/auth/alerts/test', {'channel': channel}, status=429)
    assert len(receiver.telegram) == 1
    assert len(receiver.hook) == 2 and receiver.hook[0] == receiver.hook[1]
    assert relay.commands[0].startswith(b'EHLO ') and relay.commands[1:] in ([], [b'QUIT\r\n'])
    requested = api.call('GET', '/auth/security-events?action=alert.test_requested')
    outcomes = api.call('GET', '/auth/security-events?action=alert.test_finished')
    assert len(requested) == len(outcomes) == 3
    assert {record['id'] for record in requested} == {result['audit_id'] for result in results.values()}
    for record in outcomes:
        channel = record['target_label']
        assert record['detail'] == dict(request_id=results[channel]['audit_id'], status=results[channel]['status'])
    data = json.dumps([results, requested, outcomes])
    assert all(value not in data for value in (receiver.token, receiver.bearer, HOST, 'test-chat', '@example.test'))
    print('PASS Telegram over HTTPS, webhook 503 to 200 with bearer, plaintext SMTP refused')
    print('PASS three per-channel cooldowns and three redacted request/outcome audit pairs')


def operational(panel, receiver):
    """Use actual billable traffic, expiration, a rejected listener and a disconnect."""
    from signed_tunnel_fixture.local import LO, process_alive, wait_until
    from .billing import after
    from .lifecycle import request

    def delivered(event, *details):
        def match():
            return next((item['message'] for item in receiver.hook if item['event_type'] == event
                         and all(value in item['message'] for value in details)), None)
        message = wait_until('authenticated ' + event + ' notification', match, seconds=95)
        print('PASS HTTPS received ' + event, flush=True)
        return message

    api = panel.api
    api.call('PUT', '/auth/security-settings', dict(
        alert_tg_enabled=False, alert_smtp_enabled=False, alert_webhook_enabled=True,
        alert_webhook_url=f'https://{HOST}:{receiver.server_port}/webhook'))
    entry, exit_node = panel.setup_node('ingress'), panel.setup_node('egress')
    panel.ingress = panel.group('entry', 'ingress', [entry])
    panel.egress = panel.group('exit', 'egress', [exit_node])
    for node in (entry, exit_node):
        wait_until('authenticated agent', lambda node=node: process_alive(node['process'], node['name'])
                   and (node['state'] / 'crl-wire.json').is_file())
    extra = panel.alloc()
    api.call('PATCH', '/nodes/' + entry['id'], dict(
        port_pool_spec=f'{panel.user_port},{extra}', monthly_traffic_limit_bytes=1))
    body = request(panel, exit_node, matcher_value=str(panel.user_port),
                   pinned_ingress_node_id=entry['id'], expires_at=after(42))
    route = api.call('POST', '/routes', body, 201)['id']
    panel.verify(route, entry, [(exit_node, 'tls')])
    with socket.create_server((LO, extra)):
        blocked = request(panel, exit_node, matcher_value=str(extra), pinned_ingress_node_id=entry['id'])
        second = api.call('POST', '/routes', blocked, 201)['id']
        failed = delivered('route.status', 'failed', entry['id'], second)
        assert re.search(r' version=[1-9][0-9]*$', failed)
    quota = delivered('node_quota_alert', entry['id'])
    payload = json.loads(quota.split('\n', 1)[1])
    assert payload['monthly_traffic_limit_bytes'] == 1 and int(payload['counted_quota_bytes']) > 0
    policy = api.call('POST', '/quota-policies', dict(
        name='expiry', traffic_limit_bytes=1_000_000, max_rules=8, max_ports=8,
        allow_direct=True, allow_udp=False, reset_cycle='none', cutoff_mode='hard_cut',
        allowed_ingress_group_ids=[panel.ingress], allowed_egress_group_ids=[panel.egress]), 201)
    deadline = after(32)
    api.call('PATCH', '/nodes/' + exit_node['id'], dict(expires_at=deadline))
    limits = dict(workspace_id=panel.workspace, policy_id=policy['id'], total_bytes=1_000)
    grant = api.call('POST', '/quota-grants', dict(limits, expires_at=deadline), 201)['id']
    panel.verify(route, entry, [(exit_node, 'tls')])
    for percent in (80, 100):
        delivered('workspace_quota_alert', panel.workspace, f'usage={percent}%')
    assert api.call('GET', f'/quota-grants/{grant}')['used_bytes'] == 1_000
    delivered('routes_expired', 'count=1')
    assert api.call('GET', f'/routes/{route}')['lifecycle_state'] == 'expired_suspended'
    panel.children.stop(entry['process'])
    delivered('node_offline', entry['id'])
    expiry(panel, receiver, delivered, exit_node['id'], grant, limits, deadline)


def expiry(panel, receiver, delivered, node_id, grant, limits, deadline):
    from datetime import datetime
    from .billing import after

    def arrived(at):
        label = f'expires_at={int(datetime.fromisoformat(at).timestamp())}'
        delivered('node_expired', node_id, label)
        delivered('quota_grant_expired', panel.workspace, grant, label)

    def check_count(expected):
        for kind, key in [('node_expired', node_id), ('quota_grant_expired', grant)]:
            notices = [item['message'] for item in receiver.hook
                       if item['event_type'] == kind and key in item['message']]
            assert len(notices) == len(set(notices)) == expected, notices

    arrived(deadline)
    panel.children.stop(panel.panel_process)
    os.environ['RELVO_ALERT_WEBHOOK_SECRET'] = receiver.bearer
    try:
        panel.restart_panel()
    finally:
        os.environ.pop('RELVO_ALERT_WEBHOOK_SECRET')
    # Another expiring grant proves the restarted scheduler finished a sweep.
    sentinel = panel.api.call('POST', '/quota-grants', dict(limits, expires_at=after(8)), 201)
    delivered('quota_grant_expired', panel.workspace, sentinel['id'])
    check_count(1)
    renewed = after(8)
    panel.api.call('PATCH', '/nodes/' + node_id, dict(expires_at=renewed))
    panel.api.call('POST', f'/quota-grants/{grant}/extend', dict(expires_at=renewed))
    arrived(renewed)
    check_count(2)
    assert sum(item['event_type'] == 'workspace_quota_alert' for item in receiver.hook) == 2
    print('PASS node and quota grant expiry each once across restart and once on renewal', flush=True)
