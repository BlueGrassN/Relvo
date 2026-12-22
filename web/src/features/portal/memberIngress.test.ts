import { expect, it, vi } from 'vitest';
import { memberIngress } from './memberIngress';
import { buildCreatePayload, emptyRouteForm } from '../routes/routeForm';
import type { PortalQuotaRead } from './usePortalQuota';
import type { QuotaGrantResponse, QuotaPolicyResponse, RouteResponse } from '../routes/routesApi';

vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));

function ready<T>(items: T[]): PortalQuotaRead<T> {
  return { kind: 'ready', items, fetching: false,
    pager: { list: 'grants', page: 1, pages: 1, total: items.length, current: () => true, go: () => {}, reload: () => {} } };
}

it('skips withheld plans even when the ingress and the lifecycle are valid', () => {
  const direct: RouteResponse = {
    ...buildCreatePayload(emptyRouteForm('one')), id: 'direct', ingress_group_id: '11111111-1111-4111-8111-111111111111',
    lifecycle_state: 'active', traffic_used_bytes: 0,
  };
  const grants = { ...ready<QuotaGrantResponse>([]), kind: 'empty' as const };
  const plans = { ...ready<QuotaPolicyResponse>([]), kind: 'empty' as const };
  const rows = [direct, { ...direct, id: 'managed', targets: [], hops: [] }];
  expect(memberIngress(rows, 'one', grants, plans).routes).toEqual([direct]);
});

it('uses the first active policy and denies access when the policy is missing or the balance is spent', () => {
  const grant: QuotaGrantResponse = { id: 'one', read_only: false, policy_id: 'early', workspace_id: 'one', total_bytes: 100,
    used_bytes: 0, expires_at: '2098-01-01T00:00:00Z' };
  const denied: QuotaPolicyResponse = {
    id: 'early', name: 'Operator', allow_direct: false, allow_udp: false, reset_cycle: 'none',
    traffic_limit_bytes: 100, max_ports: 1, max_rules: 1,
    allowed_ingress_group_ids: [], allowed_egress_group_ids: [], cutoff_mode: 'hard_cut',
  };
  const late = { ...grant, id: 'two', policy_id: 'base', expires_at: null };
  const policies = ready([denied, { ...denied, id: 'base', allow_direct: true }]);
  const rows: RouteResponse[] = [];
  expect(memberIngress(rows, 'one', ready([late, grant]), policies).reason).toBe('noDirect');
  const expired = { ...grant, expires_at: '2000-01-01T00:00:00Z' };
  expect(memberIngress(rows, 'one', ready([expired, late]), policies).reason).toBe('noIngress');
  const missing = { ...ready<QuotaPolicyResponse>([]), kind: 'empty' as const };
  expect(memberIngress(rows, 'one', ready([grant]), missing).reason).toBe('checkPlan');
  expect(memberIngress(rows, 'one', ready([{ ...grant, used_bytes: 100 }]), policies).reason).toBe('checkPlan');
});
