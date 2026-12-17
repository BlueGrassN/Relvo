import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import type { SessionContextValue } from '../auth/useSession';
import { emptyHop, type RouteFormState } from './routeForm';
import { listGroups, type NodeGroupResponse } from './routesApi';

export function useRouteGroups({ status, error, me }: SessionContextValue, workspaceId?: string, enabled = true) {
  const scope = status === 'authenticated' && error == null && me?.user_id
    ? JSON.stringify([me.user_id, me.tenant_id, me.role, me.auth_method, me.scopes, workspaceId]) : null;
  // Tag the actual read, not the observer's view of cached data.
  const readTicket = useMemo(() => scope === null ? null : Symbol(), [scope]);
  const queryFn = async () => ({ ...await listGroups(), previewRead: readTicket });
  const query = useQuery({ queryKey: ['node-groups'], queryFn, enabled });
  const previewAllowed = enabled && readTicket !== null && query.isSuccess && query.fetchStatus === 'idle'
    && !query.isPlaceholderData && query.data.previewRead === readTicket;
  return { query, queryFn, previewAllowed };
}

/**
 * Apply a plugin slot patch ({@link RelvoWizardSlotProps}) to the
 * wizard's real form state. Known form fields are coerced to the
 * field's existing type (string fields take string/number/boolean
 * scalars, booleans coerce, arrays replace) so a slot patch reaches
 * `buildCreatePayload`/`buildUpdatePayload`; unknown keys are
 * returned as `extra` (kept in the slot-visible draft only, never
 * sent — payload builders whitelist form fields).
 */
export function applySlotPatch(
  form: RouteFormState,
  patch: Record<string, unknown>,
): { form: RouteFormState; extra: Record<string, unknown> } {
  const next: Record<string, unknown> = { ...form };
  const extra: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(patch)) {
    if (!(key in form)) {
      extra[key] = value;
      continue;
    }
    const current: unknown = (form as unknown as Record<string, unknown>)[key];
    if (typeof current === 'string') {
      if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') next[key] = String(value);
      else if (value == null) next[key] = '';
      else extra[key] = value;
    } else if (typeof current === 'boolean') {
      next[key] = Boolean(value);
    } else if (Array.isArray(current) && Array.isArray(value)) {
      next[key] = value;
    } else {
      extra[key] = value;
    }
  }
  return { form: next as unknown as RouteFormState, extra };
}

export function publicGroupAddresses(group: NodeGroupResponse | null): string {
  const raw = group?.public_addrs;
  if (!Array.isArray(raw) || (group?.role !== 'ingress' && group?.role !== 'hybrid')) return '';
  const clean = Array.from(raw, (value: unknown) => typeof value === 'string' ? value.trim() : '');
  return clean.every(Boolean) ? [...new Set(clean)].join(', ') : '';
}

export const SERVER_FIELDS: ReadonlySet<string> = new Set<keyof RouteFormState>([
  'workspace_id', 'ingress_group_id', 'pinned_ingress_node_id', 'sort_order',
  'direction', 'matcher_type', 'matcher_value', 'listen_port_start', 'listen_port_end',
]);

export function linkModePatch(form: RouteFormState, mode: RouteFormState['link_mode']): Partial<RouteFormState> {
  if (mode === 'direct') return { link_mode: mode, hops: [] };
  if (mode === 'single') return { link_mode: mode, hops: form.hops.length ? form.hops.slice(0, 1) : [emptyHop()] };
  return { link_mode: mode, hops: form.hops.length >= 2 ? form.hops : [...form.hops, emptyHop(), emptyHop()].slice(0, 3) };
}
