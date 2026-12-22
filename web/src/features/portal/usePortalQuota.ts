import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { listGrants, listPolicies, type PageResponse, type QuotaGrantResponse } from '../routes/routesApi';
import { matchesQuotaPage, type QuotaPager } from '../routes/useQuotaPagination';
import { isPortalSessionCurrent, portalReadKeys, PORTAL_QUOTA_PER_PAGE } from './portalEvents';

type PortalScope = { userId: string; workspaceId: string };
type List = 'grants' | 'policies';
type Page = { page: number; per_page: number };

export interface PortalQuotaRead<T> {
  kind: 'pending' | 'unavailable' | 'empty' | 'ready';
  items: readonly T[];
  pager: QuotaPager & { list: List };
  fetching: boolean;
}

// The admin hook keys its pages to the administrator and uses a different
// page size. Share its page checks and controls, but keep portal reads separate.
function usePortalPage<T extends { id: string }>(
  list: List, scope: PortalScope | null,
  read: (workspaceId: string, page: Page, signal: AbortSignal) => Promise<PageResponse<T>>,
  valid: (row: T, workspaceId: string) => boolean,
  observedPage?: number,
) {
  const client = useQueryClient();
  const [selection, select] = useState<{ scope: PortalScope; page: number } | null>(null);
  const page = observedPage ?? (selection?.scope === scope ? selection.page : 1);
  const view = useMemo(() => ({
    scope, key: scope ? portalReadKeys[list](scope.workspaceId, scope.userId, page) : ['portal-inactive', list],
  }), [scope, list, page]);
  const active = useRef<typeof view | null>(null);
  const sessionCurrent = () => scope && isPortalSessionCurrent(client, scope.userId, scope.workspaceId);
  const query = useQuery({
    queryKey: view.key,
    enabled: scope !== null,
    queryFn: async ({ signal }) => {
      if (!scope || !sessionCurrent()) throw new Error('Portal session changed');
      const data = await read(scope.workspaceId, { page, per_page: PORTAL_QUOTA_PER_PAGE }, signal);
      signal.throwIfAborted();
      if (!sessionCurrent()) throw new Error('Portal session changed');
      return data;
    },
    retry: false,
    gcTime: 0,
    staleTime: 0,
  });

  // A failed refresh can retain older rows. They do not confirm the current balance.
  const received = query.isSuccess && !query.isPlaceholderData;
  const data = scope && received && matchesQuotaPage(query.data, {
    scope: { actor: scope.userId, workspaceId: scope.workspaceId, epoch: 0 },
    page, per_page: PORTAL_QUOTA_PER_PAGE,
  }) && query.data.items.every((row) => valid(row, scope.workspaceId)) ? query.data : null;
  const pages = data ? Math.max(1, Math.min(0xffff_ffff, Math.ceil(data.total / data.per_page))) : page;
  const missing = page > pages;
  const retreat = observedPage === undefined && missing && query.fetchStatus === 'idle';

  useLayoutEffect(() => {
    active.current = view;
    // Jump straight to the new tail when an update removes one or more pages.
    if (scope && retreat && isPortalSessionCurrent(client, scope.userId, scope.workspaceId)) {
      select({ scope, page: pages });
    }
    return () => { active.current = null; };
  }, [client, scope, view, retreat, pages]);

  const current = () => active.current === view && !!sessionCurrent();
  const kind: PortalQuotaRead<T>['kind'] = query.isError || (received && !data) ? 'unavailable'
    : !data || missing ? 'pending' : data.total === 0 ? 'empty' : 'ready';
  const pager: PortalQuotaRead<T>['pager'] = {
    list, page, pages, total: data?.total, current,
    reload: () => { if (current() && !query.isFetching) void query.refetch(); },
    go: (next) => {
      if (!scope || !current() || !Number.isInteger(next) || next === page || next < 1 || next > pages) return;
      active.current = null;
      select({ scope, page: next });
    },
  };
  return { view, kind, pager, fetching: query.isFetching, updatedAt: query.dataUpdatedAt, items: data?.items ?? [] };
}

const validGrant = (grant: QuotaGrantResponse, workspaceId: string) =>
  grant.workspace_id === workspaceId && typeof grant.read_only === 'boolean'
  && Number.isFinite(grant.total_bytes) && Number.isFinite(grant.used_bytes);

export function usePortalQuota(scope: PortalScope | null, grantPage?: number) {
  const grants = usePortalPage('grants', scope, listGrants, validGrant, grantPage);
  const policies = usePortalPage('policies', scope, (_, page, signal) => listPolicies(page, signal), (policy) =>
    typeof policy.name === 'string' && Array.isArray(policy.allowed_ingress_group_ids)
      && Array.isArray(policy.allowed_egress_group_ids));
  return { grants, policies };
}

/** Only the open ingress picker needs every grant. Share the visible quota
 * page so a grant event on any page retires the entire previous read. */
export function useMemberQuota(scope: PortalScope | null, visiblePage: number) {
  const client = useQueryClient();
  const { grants, policies } = usePortalQuota(scope, visiblePage);
  const { total, pages } = grants.pager;
  const anchor = client.getQueryState(grants.view.key);
  const collect = scope && grants.kind === 'ready' && total !== grants.items.length;
  const query = useQuery({
    queryKey: collect ? [...grants.view.key, 'ingress', grants.updatedAt, anchor?.dataUpdateCount]
      : ['portal-inactive', 'ingress-grants'],
    enabled: !!collect && anchor?.fetchStatus === 'idle',
    queryFn: async ({ signal }) => {
      if (!scope || total === undefined) throw new Error('Missing quota scope');
      const { workspaceId, userId } = scope;
      const current = () => {
        signal.throwIfAborted();
        if (!isPortalSessionCurrent(client, userId, workspaceId)
          || client.getQueryState(grants.view.key)?.dataUpdateCount !== anchor?.dataUpdateCount) {
          throw new Error('Quota read changed');
        }
      };
      const rows: QuotaGrantResponse[] = [];
      const seen = new Set<string>();
      const per_page = PORTAL_QUOTA_PER_PAGE;
      current();
      for (let page = 1; page <= pages; page++) {
        const data: PageResponse<QuotaGrantResponse> = page === visiblePage ? { page, per_page, total, items: grants.items }
          : await listGrants(workspaceId, { page, per_page }, signal);
        current();
        if (!matchesQuotaPage(data, { scope: { actor: userId, workspaceId, epoch: 0 }, page, per_page })
          || data.total !== total || data.items.length !== Math.min(per_page, total - rows.length)) {
          throw new Error('Inconsistent grant page');
        }
        for (const grant of data.items) {
          if (!validGrant(grant, workspaceId) || seen.has(grant.id)) throw new Error('Inconsistent grant rows');
          seen.add(grant.id);
          rows.push(grant);
        }
      }
      if (rows.length !== total) throw new Error('Incomplete grant list');
      return rows;
    },
    gcTime: 0, staleTime: Infinity, retry: false, retryOnMount: false,
  });
  if (!collect) return { grants, policies };
  const kind: PortalQuotaRead<QuotaGrantResponse>['kind'] = query.isError ? 'unavailable'
    : query.isSuccess && !query.isPlaceholderData ? 'ready' : 'pending';
  return { grants: { ...grants, kind, items: kind === 'ready' ? query.data ?? [] : [] }, policies };
}
