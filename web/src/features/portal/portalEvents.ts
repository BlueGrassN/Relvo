import type { QueryClient } from '@tanstack/react-query';
import type { PanelStreamEvent } from '../../api/client';
import type { PanelEventsContextValue } from '../../app/PanelEvents';
import type { MeResponse } from '../auth/authApi';
import { deriveSessionStatus, ME_QUERY_KEY } from '../auth/useSession';

export const PORTAL_ROUTES_PER_PAGE = 200;
export const PORTAL_QUOTA_PER_PAGE = 20;

export const portalReadKeys = {
  routes: (workspaceId: string | undefined, userId: string | undefined, page: number, q = '') => {
    const key = ['portal-routes', workspaceId, userId, page, PORTAL_ROUTES_PER_PAGE] as const;
    return q ? [...key, { q }] as const : key;
  },
  grants: (workspaceId: string | undefined, userId: string | undefined, page: number) =>
    ['quota-grants', 'portal', workspaceId, userId, page, PORTAL_QUOTA_PER_PAGE] as const,
  policies: (workspaceId: string | undefined, userId: string | undefined, page: number) =>
    ['quota-policies', 'portal', workspaceId, userId, page, PORTAL_QUOTA_PER_PAGE] as const,
};

type PortalRead = 'routes' | 'grants';
const REFRESH_WINDOW_MS = 100;

function matchingRead({ type, data }: PanelStreamEvent, workspaceId: string): PortalRead | null {
  if (type !== 'route.changed' && type !== 'quota.grant_changed') return null;
  if (!data || typeof data !== 'object' || Array.isArray(data) || !Object.hasOwn(data, 'workspace_id')) {
    return null;
  }
  const payload = data as Record<string, unknown>;
  if (payload.workspace_id !== workspaceId) return null;

  const idKey = type === 'route.changed' ? 'route_id' : 'grant_id';
  const resourceId = payload[idKey];
  if (!Object.hasOwn(payload, idKey) || typeof resourceId !== 'string' || !resourceId.trim()) return null;
  return type === 'route.changed' ? 'routes' : 'grants';
}

interface PortalReadView {
  readonly key: readonly unknown[];
}

interface PortalRefreshScope {
  queryClient: QueryClient;
  subscribe: PanelEventsContextValue['subscribe'];
  userId: string;
  workspaceId: string;
  getView: (read: PortalRead) => PortalReadView | null;
}

// The session can change in the cache before React commits observer cleanup.
export function isPortalSessionCurrent(queryClient: QueryClient, userId: string, workspaceId: string): boolean {
  const state = queryClient.getQueryState<MeResponse>(ME_QUERY_KEY);
  if (!state?.data) return false;
  const { data, status, error } = state;
  return data.user_id === userId && data.tenant_id === workspaceId
    && deriveSessionStatus({
      data, isPending: status === 'pending', isError: status === 'error', error,
    }).status === 'authenticated';
}

/** Refresh read models only; a stream hint is neither permission nor rule status. */
export function subscribePortalRefresh({
  queryClient, subscribe, userId, workspaceId, getView,
}: PortalRefreshScope) {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const pending = new Map<PortalRead, PortalReadView>();

  const waiting = new Map<PortalRead, { view: PortalReadView; flight: Promise<unknown> }>();
  const isCurrent = () => !stopped && isPortalSessionCurrent(queryClient, userId, workspaceId);

  const refresh = (read: PortalRead, view: PortalReadView) => {
    const current = () => isCurrent() && view === getView(read);
    if (!current()) return;
    const filters = { queryKey: view.key, exact: true, type: 'active' } as const;
    const cache = queryClient.getQueryCache();
    const query = cache.find(filters);
    const flight = query?.promise;
    if (!flight) {
      void queryClient.invalidateQueries(filters);
      return;
    }

    // Invalidating now would reuse a first fetch or cancel a slow refetch.
    // Share one trailing read across event windows and saves for this flight.
    const queued = waiting.get(read);
    if (queued?.view === view && queued.flight === flight) return;
    const request = { view, flight };
    waiting.set(read, request);
    const settled = () => {
      if (waiting.get(read) !== request) return;
      waiting.delete(read);
      // Navigation, account changes or a newer fetch supersede this hint.
      if (current() && cache.find(filters) === query && !query?.promise) {
        void queryClient.invalidateQueries(filters);
      }
    };
    void flight.then(settled, settled);
  };

  const flush = () => {
    const batch = [...pending];
    pending.clear();
    timer = undefined;
    for (const [read, view] of batch) refresh(read, view);
  };

  const unsubscribe = subscribe((event) => {
    const read = matchingRead(event, workspaceId);
    if (!read || !isCurrent()) return;
    const view = getView(read);
    if (!view) return;
    pending.set(read, view);
    // Fixed window from the first event: at most one refresh per key per
    // window, even under a sustained burst. SSE IDs can restart on reconnect.
    if (timer === undefined) timer = setTimeout(flush, REFRESH_WINDOW_MS);
  });

  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
    pending.clear();
    waiting.clear();
    unsubscribe();
  };
  return { refresh, stop };
}
