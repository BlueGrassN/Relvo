import { isUuid, NIL_UUID } from '../routes/routeForm';
import type { QuotaGrantResponse, QuotaPolicyResponse, RouteResponse } from '../routes/routesApi';
import type { QuotaPager } from '../routes/useQuotaPagination';
import { readExpiry } from './PortalQuota';
import { managedTerms } from '../routes/quotaLifecycle';
import type { PortalQuotaRead } from './usePortalQuota';

export interface MemberIngress {
  routes: readonly RouteResponse[];
  allowUdp: boolean;
  reason?: 'checkPlan' | 'noIngress' | 'noDirect' | 'loading' | 'readError';
  pager?: Pick<QuotaPager, 'page' | 'pages' | 'go'>;
  policyPager?: QuotaPager;
  retry?: () => void;
}

const valid = (id?: string) => typeof id === 'string' && isUuid(id) && id !== NIL_UUID;

/** Only reuse the exact ingress pair from an active, visible workspace rule.
 * Neither a policy ID nor a pin by itself supplies a global group directory.
 * The server rechecks the group, membership, quota and ports on save. */
export function memberIngress(
  rows: readonly RouteResponse[], workspaceId: string,
  grants: PortalQuotaRead<QuotaGrantResponse>, policies: PortalQuotaRead<QuotaPolicyResponse>,
  now = Date.now(),
): MemberIngress {
  const unavailable = (reason: MemberIngress['reason']): MemberIngress => ({ routes: [], allowUdp: false, reason });
  if (grants.kind === 'pending') return unavailable('loading');
  let policy: QuotaPolicyResponse | undefined;
  // Mirror operator policy precedence. Extra capacity cannot broaden network access.
  // A partial page cannot establish which grant applies to this workspace.
  if (grants.kind !== 'empty') {
    if (grants.kind !== 'ready' || grants.items.length !== grants.pager.total) return unavailable('checkPlan');
    const all: (QuotaGrantResponse & { time: number; expired: boolean })[] = [];
    for (const grant of grants.items) {
      const expiry = readExpiry(grant.expires_at);
      if (grant.workspace_id !== workspaceId || expiry.kind === 'unknownExpiry') return unavailable('checkPlan');
      if (grant.external_ref === 'relvo:quota:v1:' + grant.id && !managedTerms(grant)) return unavailable('checkPlan');
      all.push({ ...grant, time: expiry.kind === 'dated' ? expiry.instant : Infinity,
        expired: expiry.kind === 'dated' && expiry.deadline <= now });
    }
    all.sort((a, b) => a.time - b.time || a.id.localeCompare(b.id));
    if (policies.kind === 'pending') return unavailable('loading');
    const active = all.filter(g => !g.expired);
    if (policies.kind === 'unavailable' || !active.some(g => g.total_bytes > g.used_bytes)
      || active.some(g => managedTerms(g)?.maxRules === 0)) return unavailable('checkPlan');
    const base = active.find(g => !managedTerms(g)) ?? all.findLast(g => !managedTerms(g));
    if (base) {
      policy = policies.items.find(p => p.id === base.policy_id);
      if (!policy) return unavailable('checkPlan');
      if (!policy.allow_direct || policy.allowed_egress_group_ids.length) return unavailable('noDirect');
    }
  }

  const allowed = policy?.allowed_ingress_group_ids;
  const routes = rows.filter(row => row?.workspace_id === workspaceId && row.lifecycle_state === 'active'
    && (row.ingress_group_id == null || valid(row.ingress_group_id))
    && (row.pinned_ingress_node_id == null || valid(row.pinned_ingress_node_id))
    && (row.ingress_group_id || row.pinned_ingress_node_id)
    && (!allowed?.length || !!row.ingress_group_id && allowed.includes(row.ingress_group_id)));
  return routes.length ? { routes, allowUdp: policy ? policy.allow_udp === true : true } : unavailable('noIngress');
}
