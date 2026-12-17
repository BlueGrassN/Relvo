import { expect, it, vi } from 'vitest';
import { memberIngress } from './memberIngress';
import type { PortalQuotaRead } from './usePortalQuota';
import type { QuotaGrantResponse, QuotaPolicyResponse, RouteResponse } from '../routes/routesApi';

vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));

function ready<T>(items: T[]): PortalQuotaRead<T> {
  return { kind: 'ready', items, fetching: false,
    pager: { list: 'grants', page: 1, pages: 1, total: items.length, current: () => true, go: () => {}, reload: () => {} } };
}

it('keeps the network policy when a supplemental balance expires sooner', () => {
  const extra: QuotaGrantResponse = { id: 'extra', policy_id: 'extra', workspace_id: 'one', total_bytes: 100,
    used_bytes: 0, expires_at: '2098-01-01T00:00:00Z', external_ref: 'relvo:quota:v1:extra',
    metadata: { max_rules: 5, unlimited_traffic: false } };
  const denied: QuotaPolicyResponse = {
    id: 'base', name: 'Operator', allow_direct: false, allow_udp: false, reset_cycle: 'none',
    traffic_limit_bytes: 100, max_ports: 1, max_rules: 1,
    allowed_ingress_group_ids: [], allowed_egress_group_ids: [], cutoff_mode: 'hard_cut',
  };
  const operator = { ...extra, id: 'original', policy_id: denied.id, expires_at: null, external_ref: null };
  const policies = ready([denied, { ...denied, id: 'extra', allow_direct: true }]);
  const rows: RouteResponse[] = [];
  for (const expires_at of [null, '2000-01-01T00:00:00Z']) {
    const state = memberIngress(rows, 'one', ready([extra, { ...operator, expires_at }]), policies);
    expect(state.reason).toBe('noDirect');
  }
  const privateOnly = { ...ready<QuotaPolicyResponse>([]), kind: 'empty' as const };
  expect(memberIngress(rows, 'one', ready([extra]), privateOnly).reason).toBe('noIngress');
  expect(memberIngress(rows, 'one', ready([extra, operator]), privateOnly).reason).toBe('checkPlan');
  expect(memberIngress(rows, 'one', ready([{ ...extra, used_bytes: 100 }]), policies).reason).toBe('checkPlan');
});
