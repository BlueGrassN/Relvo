"""Use live port ownership and delivery to check quota and expiration transitions."""
import http.client
import json
import time

from signed_tunnel_fixture.local import LO, TARGET, owned_listeners, wait_until
from signed_tunnel_fixture.peer import Peer

from .billing import after


def policy(panel, total):
    policy = panel.api.call('POST', '/quota-policies', dict(
        name='capped', traffic_limit_bytes=total,
        max_rules=2, max_ports=1, allow_direct=True, allow_udp=False,
        allowed_ingress_group_ids=[panel.ingress], allowed_egress_group_ids=[panel.egress],
        cutoff_mode='hard_cut'), 201)
    return panel.api.call('POST', '/quota-grants', dict(
        workspace_id=panel.workspace, policy_id=policy['id'], total_bytes=total), 201)['id']


def request(panel, exit_node, **overrides):
    return dict(workspace_id=panel.workspace, ingress_group_id=panel.ingress, protocol='tcp',
                direction='forward', matcher_type='port', listen_ip_override=LO,
                targets=[dict(host=TARGET, port=panel.echo.port, allow_private_lan=True)],
                hops=[dict(node_id=exit_node['id'], hop_index=0, scheme='tls',
                           endpoint=f'{TARGET}:{exit_node["ports"]["tls"]}',
                           server_name=exit_node['id'].replace('-', '') + '.node.relvo.internal')],
                **overrides)


def closed(panel, route, state, sockets):
    start = time.monotonic()

    def check():
        return (panel.api.call('GET', f'/routes/{route}')['lifecycle_state'] == state and
                all(panel.user_port not in owned_listeners(agent) for agent in sockets))

    wait_until(f'{state} and no listeners', check, seconds=90)
    before = panel.echo.calls
    for port in sockets.values():
        try:
            assert not panel.echo.probe(port)
        except (ConnectionError, TimeoutError):
            pass
    assert before == panel.echo.calls
    print(f'PASS {state}, {len(sockets)} listeners withdrawn in {time.monotonic() - start:.3f}s', flush=True)


def cutoff(panel, entry, exit_node):
    per_rule = panel.options.case == 'rule'
    grant = policy(panel, 1_000_000 if per_rule else 1000)
    body = request(panel, exit_node, matcher_value=str(panel.user_port),
                   pinned_ingress_node_id=entry['id'], traffic_limit_bytes=1000 if per_rule else 1_000_000)
    route = panel.api.call('POST', '/routes', body, 201)['id']
    panel.verify(route, entry, [(exit_node, 'tls')])
    closed(panel, route, 'quota_exceeded', {entry['process']: panel.user_port})
    used = panel.api.call('GET', f'/quota-grants/{grant}')['used_bytes']
    assert used == (81209 if per_rule else 1000), used
    assert panel.api.call('GET', f'/routes/{route}')['traffic_used_bytes'] == 81209
    print(f'PASS stricter {panel.options.case} cutoff, grant charge {used}', flush=True)


def expire(panel, entry, exit_node):
    other = panel.setup_node('secondary')
    panel.children.stop(other['process'])
    a, b = panel.alloc(), panel.alloc()
    for node, extra in [(entry, a), (other, b)]:
        panel.api.call('PATCH', '/nodes/' + node['id'], dict(port_pool_spec=f'{panel.user_port},{extra}'))
    with Peer(panel, other, exit_node['ports']['tls']) as second:
        panel.members(panel.ingress, [entry, other])
        policy(panel, 10_000_000)
        body = request(panel, exit_node, matcher_value='', expires_at=after(15))
        applied = panel.api.call('POST', '/routes', body, 201)
        route = applied['id']
        assert applied['listen_port_start'] == applied['listen_port_end'] == panel.user_port
        panel.statuses(route, [entry, other, exit_node])
        sockets = {entry['process']: panel.user_port, second: second.client_port}
        for agent, port in sockets.items():
            assert panel.user_port in owned_listeners(agent)
            wait_until('group traffic reaches target', lambda: panel.echo.probe(port))
        print('PASS only common port allocated on both real ingress agents', flush=True)
        denied = request(panel, exit_node, matcher_value=str(a), pinned_ingress_node_id=entry['id'])
        api = panel.api
        conn = http.client.HTTPSConnection(LO, api.port, context=api.context, timeout=4)
        try:
            conn.request('POST', '/api/v1/routes', json.dumps(denied), {
                'Origin': api.origin, 'Content-Type': 'application/json',
                'Cookie': '; '.join(f'{k}={v}' for k, v in api.cookies.items()),
                'x-csrf-token': api.cookies['relvo_csrf']})
            response = conn.getresponse()
            assert response.status == 402
            problem = json.load(response)
            assert problem['code'] == 'QUOTA_EXCEEDED' and problem['details']['cap'] == 'max_ports'
        finally:
            conn.close()
        assert a not in owned_listeners(entry['process'])
        assert panel.api.call('GET', '/routes')['total'] == 1
        print('PASS second port denied at cap, existing forwarding intact', flush=True)
        assert panel.echo.probe(panel.user_port)
        closed(panel, route, 'expired_suspended', sockets)
