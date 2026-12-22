import { useContext } from 'react';
import { PortalExtensionContext } from './extensions';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { listRoutes, type PageResponse, type RouteResponse } from '../routes/routesApi';
import { memberIngress, type MemberIngress } from './memberIngress';
import { isPortalSessionCurrent, portalReadKeys, PORTAL_ROUTES_PER_PAGE } from './portalEvents';
import { useMemberQuota } from './usePortalQuota';

type Scope = { userId: string; workspaceId: string };

function matchesPage(data: PageResponse<RouteResponse>, page: number): boolean {
  return data.page === page && data.per_page === PORTAL_ROUTES_PER_PAGE
    && Number.isSafeInteger(data.total) && data.total >= 0
    && Array.isArray(data.items) && data.items.length <= data.per_page;
}

export function usePortalRoutes(scope: Scope | null, page: number, q = '') {
  const client = useQueryClient();
  const current = () => scope && isPortalSessionCurrent(client, scope.userId, scope.workspaceId);
  const query = useQuery({
    queryKey: scope ? portalReadKeys.routes(scope.workspaceId, scope.userId, page, q) : ['portal-inactive', 'routes'],
    queryFn: async ({ signal }) => {
      if (!scope || !current()) throw new Error('Portal session changed');
      const data = await listRoutes({
        workspace_id: scope.workspaceId, page, per_page: PORTAL_ROUTES_PER_PAGE, ...(q ? { q } : {}),
      });
      // Do not retain late reads after the last observer leaves the view.
      signal.throwIfAborted();
      if (!current()) throw new Error('Portal session changed');
      return data;
    },
    enabled: scope !== null,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    refetchInterval: false,
  });
  const serverPage = scope && query.isSuccess && !query.isPlaceholderData ? query.data : null;
  const data = serverPage && matchesPage(serverPage, page) ? serverPage : null;
  return { query, data, listError: query.isError || (serverPage !== null && data === null) };
}

/** Always start at the unfiltered first page. Share verified reads for the
 * same actor and page, never the list's search term or pagination controls. */
export function useMemberIngress(scope: Scope | null, page: number, grantPage: number, go: (page: number) => void): MemberIngress | undefined {
  const { selectPolicy } = useContext(PortalExtensionContext);
  const client = useQueryClient();
  const { query, data, listError } = usePortalRoutes(scope, page);
  const { grants, policies } = useMemberQuota(scope, grantPage);
  if (!scope) return;
  const offset = (page - 1) * PORTAL_ROUTES_PER_PAGE;
  if (listError || (data && (offset + data.items.length > data.total || (!data.items.length && data.total > 0)))) {
    return { reason: 'readError', routes: [], allowUdp: false, retry: () => {
      if (page > 1) go(1);
      else void query.refetch();
    } };
  }
  // Query observers can report an optimistic refresh before the underlying
  // read starts. Only use settled data for the exact scope and page.
  const refreshing = (key: readonly unknown[]) => client.getQueryState(key)?.fetchStatus === 'fetching';
  if (!data || refreshing(portalReadKeys.routes(scope.workspaceId, scope.userId, page))
    || refreshing(grants.view.key) || (grants.kind === 'ready' && refreshing(policies.view.key))) {
    return { reason: 'loading', routes: [], allowUdp: false };
  }
  if (grants.kind === 'unavailable') {
    return { reason: 'readError', routes: [], allowUdp: false, retry: grants.pager.reload };
  }
  const result = memberIngress(data.items, scope.workspaceId, grants, policies, Date.now(), selectPolicy);
  if (result.reason === 'checkPlan' && policies.pager.pages > 1 && grants.kind === 'ready') {
    return { ...result, policyPager: policies.pager };
  }
  const pages = Math.max(1, Math.min(0xffff_ffff, Math.ceil(data.total / data.per_page)));
  return pages > 1 && (!result.reason || result.reason === 'noIngress')
    ? { ...result, pager: { page, pages, go } } : result;
}
