"""Verify accounting and listener changes using native network traffic and read-only SQL."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import sqlite3
from uuid import UUID

from signed_tunnel_fixture.local import wait_until
from signed_tunnel_fixture.outage import UP, DOWN


def after(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def limits(panel):
    policy = panel.api.call('POST', '/quota-policies', dict(
        name='network', traffic_limit_bytes=1_000_000,
        max_rules=2, max_ports=1, allow_direct=True, allow_udp=False, reset_cycle='none',
        allowed_ingress_group_ids=[panel.ingress], allowed_egress_group_ids=[panel.egress],
        cutoff_mode='hard_cut'), 201)
    grants = []
    for total, expiry in [(1_000_000, None), (10_000, after(7200))]:
        grant = panel.api.call('POST', '/quota-grants', dict(
            workspace_id=panel.workspace, policy_id=policy['id'], total_bytes=total, expires_at=expiry), 201)
        grants.append(grant['id'])
    return grants


def ledger(panel, route):
    with closing(sqlite3.connect(f'file:{panel.root}/panel.db?mode=ro', uri=True)) as db:
        ids = route, UUID(route).bytes
        return db.execute("""
            SELECT leg_role, raw_in_bytes, raw_out_bytes, wire_rx_bytes, wire_tx_bytes,
                applied_multiplier_bps, applied_overhead_bps, billed_bytes
            FROM traffic_delta WHERE route_id IN (?,?) ORDER BY leg_role""", ids).fetchall()


def charge(panel, route, factor, overhead):
    def check():
        rows = ledger(panel, route)
        if {row[0] for row in rows} != {'ingress', 'egress'}:
            return False
        if sum(row[1] + row[2] for row in rows) < UP + DOWN:
            return False
        for role, raw_in, raw_out, _, _, multiplier, fee, billed in rows:
            assert (multiplier, fee) == (factor, overhead), (role, multiplier, fee)
            assert billed == ((raw_in + raw_out) * factor * overhead + 50_000_000) // 100_000_000
        for role in ('ingress', 'egress'):
            raw = (UP, DOWN) if role == 'ingress' else (0, 0)
            for index, expected in enumerate((*raw, UP + DOWN, UP + DOWN), 1):
                if sum(row[index] for row in rows if row[0] == role) != expected:
                    return False
        return sum(row[7] for row in rows)

    billed = wait_until('single-counted ingress and exact wire bytes on both agents', check, seconds=95)
    assert panel.api.call('GET', f'/routes/{route}')['traffic_used_bytes'] == billed
    return billed


def exercise(panel, entry, exit_node):
    grants = limits(panel)
    panel.api.call('PATCH', f'/node-groups/{panel.egress}', dict(multiplier_bps=15000))
    overhead = 10300
    total = 0
    for mode, factor in [('ingress_only', 12000), ('sum', 27000), ('product', 18000)]:
        panel.api.call('PATCH', f'/node-groups/{panel.ingress}', dict(
            multiplier_mode=mode, multiplier_bps=12000, overhead_factor_bps=overhead))
        path = [(exit_node, 'tls')]
        route = panel.make_route(path, entry)
        panel.verify(route, entry, path)
        billed = charge(panel, route, factor, overhead)
        total += billed
        used = [panel.api.call('GET', f'/quota-grants/{grant}')['used_bytes'] for grant in grants]
        assert used == [total - 10000, 10000], (used, total)
        print(f'PASS {mode}, M={factor}, K={overhead}, charged {billed}, grants {used}', flush=True)
        panel.delete(route, entry)
