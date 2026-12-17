import { useLayoutEffect, useRef, useState } from 'react';
import { useQueryClient, type QueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { isApiClientError } from '../../api/client';
import { apiRequest, getWithQuery, deleteWithStatus } from '../../api/request';
import type { CutoffMode, PageQuery, PageResponse, ResetCycle } from './routesApi';
import { localizedError } from './routeErrors';
import type { GrantPolicyChoice } from './useGrantPolicyChoice';

export interface QuotaPolicyResponse extends QuotaPolicyCreateRequest {
  id: string;
}

/** Mirror of backend `QuotaGrantResponse` (`dto/quota.rs`). */
export interface QuotaGrantResponse {
  id: string;
  workspace_id: string;
  policy_id: string;
  total_bytes: number;
  used_bytes: number;
  reset_at?: string | null;
  expires_at?: string | null;
  external_ref?: string | null;
  metadata?: unknown;
}

export function managedTerms(grant?: QuotaGrantResponse) {
  if (!grant || grant.id !== grant.policy_id || grant.external_ref !== 'relvo:quota:v1:' + grant.id) return;
  const data = grant.metadata;
  if (!data || typeof data !== 'object' || !('max_rules' in data) || !('unlimited_traffic' in data)
    || typeof data.unlimited_traffic !== 'boolean'
    || (data.max_rules !== null && (typeof data.max_rules !== 'number'
      || !Number.isInteger(data.max_rules) || data.max_rules < 0))) return;
  const name = 'display_name' in data && typeof data.display_name === 'string' ? data.display_name : '';
  return { maxRules: data.max_rules, unlimited: data.unlimited_traffic, name };
}

/** Mirror of backend `QuotaGrantCreateRequest` (`dto/quota.rs`); `used_bytes`/`reset_at` are server-managed. */
export interface QuotaGrantCreateRequest {
  workspace_id: string;
  policy_id: string;
  total_bytes: number;
  expires_at?: string;
  external_ref?: string;
  metadata?: unknown;
}

/** Mirror of backend `QuotaPolicyCreateRequest` (`dto/quota.rs`). */
export interface QuotaPolicyCreateRequest {
  name: string;
  traffic_limit_bytes: number;
  max_rules: number;
  max_ports: number;
  allowed_ingress_group_ids: string[];
  allowed_egress_group_ids: string[];
  allow_direct: boolean;
  allow_udp: boolean;
  reset_cycle: ResetCycle;
  cutoff_mode: CutoffMode;
}

/** Mirror of backend `QuotaGrantAdjustRequest` (`dto/quota.rs`). */
export interface QuotaGrantAdjustRequest {
  delta_bytes: number;
}

/** Mirror of backend `QuotaGrantExtendRequest` (`dto/quota.rs`). */
export interface QuotaGrantExtendRequest {
  extend_days?: number;
  expires_at?: string;
}

export function listGrants(
  workspaceId?: string,
  { page, per_page = 200 }: Pick<PageQuery, 'page' | 'per_page'> = {},
  signal?: AbortSignal,
): Promise<PageResponse<QuotaGrantResponse>> {
  return getWithQuery('/api/v1/quota-grants', { workspace_id: workspaceId, page, per_page }, signal);
}
export function listPolicies(query: PageQuery = {}, signal?: AbortSignal): Promise<PageResponse<QuotaPolicyResponse>> {
  return getWithQuery('/api/v1/quota-policies', { per_page: 200, ...query }, signal);
}

/** `POST /api/v1/quota-grants` (admin; server enforces). */
export function createGrant(body: QuotaGrantCreateRequest): Promise<QuotaGrantResponse> {
  return apiRequest('POST', '/api/v1/quota-grants', { body });
}
/** `POST /api/v1/quota-grants/{id}/adjust` (admin). */
export function adjustGrant(id: string, body: QuotaGrantAdjustRequest): Promise<QuotaGrantResponse> {
  return apiRequest('POST', `/api/v1/quota-grants/${encodeURIComponent(id)}/adjust`, { body });
}
/** `POST /api/v1/quota-grants/{id}/extend` (admin). */
export function extendGrant(id: string, body: QuotaGrantExtendRequest): Promise<QuotaGrantResponse> {
  return apiRequest('POST', `/api/v1/quota-grants/${encodeURIComponent(id)}/extend`, { body });
}
/** `POST /api/v1/quota-grants/{id}/reset` (admin; empty body). */
export function resetGrant(id: string): Promise<QuotaGrantResponse> {
  return apiRequest('POST', `/api/v1/quota-grants/${encodeURIComponent(id)}/reset`, { body: {} });
}
/** `POST /api/v1/quota-policies` (admin). */
export function createPolicy(body: QuotaPolicyCreateRequest): Promise<QuotaPolicyResponse> {
  return apiRequest('POST', '/api/v1/quota-policies', { body });
}

export class QuotaChangedError extends Error {}

/** Admin edits cover the fields in the creation form. Group bindings and
 * optional limits are preserved by omission, even when the server adds data. */
type EditablePolicy = Omit<QuotaPolicyCreateRequest,
  'allowed_ingress_group_ids' | 'allowed_egress_group_ids'>;
type PolicyPatch = Partial<EditablePolicy>;

export const numericFields = [
  'traffic_limit_bytes', 'max_rules', 'max_ports',
] as const;
export type PolicyDraft = Omit<EditablePolicy, typeof numericFields[number]>
  & Record<typeof numericFields[number], string>;

export function quotaNumber(raw: string, max = Number.MAX_SAFE_INTEGER): number | null {
  const value = Number(raw);
  return /^\d+$/.test(raw.trim()) && Number.isSafeInteger(value) && value <= max ? value : null;
}

export function policyDraft(row?: QuotaPolicyResponse): PolicyDraft {
  return {
    name: row?.name ?? '',
    traffic_limit_bytes: String(row?.traffic_limit_bytes ?? 0),
    max_rules: String(row?.max_rules ?? 0),
    max_ports: String(row?.max_ports ?? 0),
    allow_udp: row?.allow_udp ?? true,
    allow_direct: row?.allow_direct ?? true,
    cutoff_mode: row?.cutoff_mode ?? 'hard_cut',
    reset_cycle: row?.reset_cycle ?? 'none',
  };
}

export function policyValues(draft: PolicyDraft): EditablePolicy | null {
  const name = draft.name.trim();
  const traffic_limit_bytes = quotaNumber(draft.traffic_limit_bytes);
  const max_rules = quotaNumber(draft.max_rules, 2147483647);
  const max_ports = quotaNumber(draft.max_ports, 2147483647);
  if (!name || traffic_limit_bytes === null || max_rules === null || max_ports === null) return null;
  return {
    name, traffic_limit_bytes, max_rules, max_ports,
    allow_direct: draft.allow_direct, allow_udp: draft.allow_udp,
    reset_cycle: draft.reset_cycle, cutoff_mode: draft.cutoff_mode,
  };
}

export function policyChanges(row: QuotaPolicyResponse, values: EditablePolicy): PolicyPatch {
  return Object.fromEntries(Object.entries(values).filter(([key, value]) =>
    value !== (key === 'name' ? row.name.trim() : row[key as keyof EditablePolicy])));
}

function policyMatches(a: QuotaPolicyResponse, b: QuotaPolicyResponse) {
  return a.id === b.id && a.name === b.name
    && numericFields.every((key) => a[key] === b[key] && Number.isSafeInteger(a[key]))
    && a.allow_direct === b.allow_direct && a.allow_udp === b.allow_udp
    && a.cutoff_mode === b.cutoff_mode && a.reset_cycle === b.reset_cycle
    && JSON.stringify(a.allowed_ingress_group_ids) === JSON.stringify(b.allowed_ingress_group_ids)
    && JSON.stringify(a.allowed_egress_group_ids) === JSON.stringify(b.allowed_egress_group_ids);
}

async function remove(path: string) {
  const { status } = await deleteWithStatus(path);
  if (status !== 204) throw new Error('Unconfirmed quota removal');
}

/** No revision field in the API. Re-read immediately before the write and
 * refuse stale drafts. The server still arbitrates concurrent operations. */
export async function writePolicy(row: QuotaPolicyResponse, patch: PolicyPatch | 'delete', current: () => boolean) {
  if (patch !== 'delete' && !Object.keys(patch).length) throw new Error('Empty quota edit');
  const path = `/api/v1/quota-policies/${encodeURIComponent(row.id)}`;
  const live = await apiRequest<QuotaPolicyResponse>('GET', path);
  if (!current() || !policyMatches(row, live)) throw new QuotaChangedError();
  if (patch === 'delete') return remove(path);
  const updated = await apiRequest<QuotaPolicyResponse>('PATCH', path, { body: patch });
  if (updated.id !== row.id || !Object.entries(patch).every(([key, value]) => updated[key as keyof EditablePolicy] === value)) {
    throw new Error('Unconfirmed quota edit');
  }
}

/** Freeze the precise grant being confirmed. Ongoing usage can change
 * between samples without replacing the grant or its agreed terms. */
export function grantTarget({ id, workspace_id, policy_id, total_bytes, reset_at, expires_at, external_ref }:
  Omit<QuotaGrantResponse, 'used_bytes'>) {
  return Object.freeze({ id, workspace_id, policy_id, total_bytes, reset_at, expires_at, external_ref });
}

export function grantTargetKey(grant: Omit<QuotaGrantResponse, 'used_bytes'>) {
  return JSON.stringify(grantTarget(grant));
}

export async function removeGrant(grant: Omit<QuotaGrantResponse, 'used_bytes'>, current: () => boolean) {
  const target = grantTargetKey(grant);
  const path = `/api/v1/quota-grants/${encodeURIComponent(grant.id)}`;
  const live = await apiRequest<QuotaGrantResponse>('GET', path);
  if (!current() || grantTargetKey(live) !== target) throw new QuotaChangedError();
  return remove(path);
}

type Resource = 'policy' | 'grant';
export function invalidateQuota(client: QueryClient, resource: Resource) {
  if (resource === 'policy') void client.invalidateQueries({ queryKey: ['quota-policies'] });
  else {
    void client.invalidateQueries({ queryKey: ['quota-grants'] });
    void client.invalidateQueries({ queryKey: ['dashboard', 'grants'] });
  }
}

/** Prevent double submission and never resume a retired form after a read. */
export function useQuotaWrite(scope: GrantPolicyChoice, resource: Resource) {
  const { t } = useTranslation('billing');
  const { t: tr } = useTranslation('routes');
  const client = useQueryClient();
  const mounted = useRef(false);
  const sending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function run(action: (current: () => boolean) => Promise<unknown>, onSuccess: () => void, deleting = false) {
    const current = () => mounted.current && scope.canWrite();
    if (!mounted.current || sending.current) return;
    if (!current()) {
      setError(t('quota.write.unconfirmed'));
      return;
    }
    sending.current = true;
    setBusy(true);
    setError('');
    try {
      await action(current);
      invalidateQuota(client, resource);
      if (mounted.current && scope.ownsDraft()) onSuccess();
    } catch (e) {
      if (e instanceof QuotaChangedError || (isApiClientError(e) && e.code === 'NOT_FOUND')) {
        invalidateQuota(client, resource);
      }
      if (mounted.current && scope.ownsDraft()) {
        const conflict = resource === 'policy' && deleting && isApiClientError(e) && e.code === 'CONFLICT';
        setError(e instanceof QuotaChangedError ? t('quota.write.changed')
          : conflict ? t('quota.write.policyInUse') : localizedError(e, tr));
      }
    } finally {
      sending.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  return { run, busy, error, clearError: () => setError('') };
}
