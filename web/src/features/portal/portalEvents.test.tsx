import { QueryClient, QueryClientProvider, QueryObserver, type QueryFunction, type QueryKey } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { useLayoutEffect, type DependencyList, type EffectCallback } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError, type PanelStreamEvent } from '../../api/client';
import type { PanelEventListener } from '../../app/PanelEvents';
import enBilling from '../../locales/en/billing.json';
import enRoutes from '../../locales/en/routes.json';
import enStatus from '../../locales/en/status.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, SessionProvider } from '../auth/useSession';
import { routesPlugin } from '../routes';

const { get, subscribe } = vi.hoisted(() => ({
  get: vi.fn<(url: string, init?: unknown) => Promise<unknown>>(),
  subscribe: vi.fn<(listener: PanelEventListener) => () => void>(),
}));

vi.mock('react', async (load) => ({
  ...await load<typeof import('react')>(),
  useLayoutEffect: vi.fn(),
}));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('@/features/auth/useSession', () => vi.importActual('../auth/useSession'));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe }) }));
vi.mock('@/components/shared/FormField', () => ({ FormField: () => null }));
vi.mock('@/components/shared/HopChainBadge', () => ({ HopChainBadge: () => null }));
vi.mock('../routes/RoutesPage', () => ({ RoutesPage: () => null }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get },
}));

const i18n = createInstance();
const workspace = 'workspace-a';
const otherWorkspace = 'workspace-b';
const member: MeResponse = {
  user_id: 'member-a', tenant_id: workspace, role: 'user', auth_method: 'session', scopes: [],
};
const nextMember = { ...member, user_id: 'member-b' };
const empty = { items: [], page: 1, per_page: 200, total: 0 };
const routeKey = ['portal-routes', workspace, member.user_id, 1, 200] as const;
const nextRouteKey = ['portal-routes', workspace, nextMember.user_id, 1, 200] as const;
const grantPage = (who = member) => ['quota-grants', 'portal', who.tenant_id, who.user_id, 1, 20] as const;
const grantKey = grantPage();
const routeRead = (id = workspace) => [
  '/api/v1/routes', { params: { query: { workspace_id: id, page: 1, per_page: 200 } } },
];
const grantRead = (id = workspace) => [
  '/api/v1/quota-grants', { params: { query: { workspace_id: id, page: 1, per_page: 20 } }, signal: expect.any(AbortSignal) },
];

const route = (id = workspace, lastEventId = '1'): PanelStreamEvent => ({
  type: 'route.changed', data: { workspace_id: id, route_id: 'rule-a', action: 'updated' }, lastEventId,
});
const grant = (id = workspace, lastEventId = '2'): PanelStreamEvent => ({
  type: 'quota.grant_changed', data: { workspace_id: id, grant_id: 'grant-a', action: 'created' }, lastEventId,
});

const listeners = new Set<PanelEventListener>();
const unsubscribe = vi.fn((listener: PanelEventListener) => { listeners.delete(listener); });
const noFetch = vi.fn(() => { throw new Error('Unexpected network access'); });
const observerStops: (() => void)[] = [];
let client: QueryClient;
type CommittedLayout = { deps: DependencyList | undefined; cleanup: ReturnType<EffectCallback> };
let committed: CommittedLayout[] = [];

function cleanupLayout({ cleanup }: CommittedLayout) {
  if (typeof cleanup === 'function') cleanup();
}

function unmountPortal() {
  const previous = committed;
  committed = [];
  previous.forEach(cleanupLayout);
}

function renderPortal() {
  const route = routesPlugin.routes?.find((entry) => entry.path === '/portal')?.element;
  if (!route) throw new Error('Missing /portal plugin entry');
  const effects = vi.mocked(useLayoutEffect);
  effects.mockClear();
  renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <SessionProvider capabilitiesOverride={[]}>{route}</SessionProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
  // The node test renderer has no commit phase. Reconcile the registered
  // portal's real layouts by hook order and dependencies. Dispose every
  // replaced layout before running any new setup.
  const layouts = [...effects.mock.calls];
  const preserved = layouts.map(([, deps], index) => {
    const current = committed[index];
    const previous = current?.deps;
    return previous && deps && previous.length === deps.length
      && deps.every((dep, i) => Object.is(dep, previous[i])) ? current : undefined;
  });
  committed.forEach((layout, index) => {
    if (!preserved[index]) cleanupLayout(layout);
  });
  committed = layouts.map(([effect, deps], index) => preserved[index] ?? { deps, cleanup: effect() });
}

function observe(queryKey: QueryKey, queryFn: QueryFunction, enabled = true) {
  client.setQueryData(queryKey, empty);
  const observer = new QueryObserver(client, { queryKey, queryFn, enabled });
  observerStops.push(observer.subscribe(() => {}));
  return observer;
}

function observePortalRead(queryKey: QueryKey, enabled = true) {
  // Keep the actual portal's query functions, not replacements for its reads.
  const queryFn = client.getQueryCache().find({ queryKey, exact: true })?.options.queryFn;
  if (typeof queryFn !== 'function') throw new Error('Missing portal read query');
  return observe(queryKey, queryFn, enabled);
}

function emit(event: PanelStreamEvent) {
  for (const listener of listeners) listener(event);
}

function currentListener() {
  expect(listeners.size).toBe(1);
  return [...listeners][0];
}

beforeEach(async () => {
  if (!i18n.isInitialized) {
    await i18n.init({ lng: 'en', resources: { en: { routes: enRoutes, status: enStatus, billing: enBilling } } });
  }
  vi.useFakeTimers();
  vi.stubGlobal('fetch', noFetch);
  noFetch.mockClear();
  unsubscribe.mockClear();
  subscribe.mockReset().mockImplementation((listener) => {
    listeners.add(listener);
    return () => unsubscribe(listener);
  });
  get.mockReset().mockImplementation(async (url) => {
    if (url !== '/api/v1/routes' && url !== '/api/v1/quota-grants') throw new Error('Unexpected portal read');
    return { data: { data: { ...empty, total: 1 } }, response: new Response() };
  });
  client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity, gcTime: Infinity } },
  });
  client.setQueryData(ME_QUERY_KEY, member);
});

afterEach(() => {
  unmountPortal();
  for (const stop of observerStops.splice(0)) stop();
  client.clear();
  listeners.clear();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  expect(noFetch).not.toHaveBeenCalled();
});

describe('/portal event refresh', () => {
  it.each(['created', 'adjusted', 'extended', 'reset', 'deleted'])('refreshes only the affected workspace after a grant is %s', async action => {
    renderPortal();
    observePortalRead(grantKey);
    const change = (workspace_id: string) => ({
      type: 'quota.grant_changed', data: { grant_id: 'grant-a', workspace_id, action }, lastEventId: action,
    });
    emit(change(otherWorkspace));
    await vi.advanceTimersByTimeAsync(100);
    expect(get).not.toHaveBeenCalled();
    emit(change(workspace));
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([grantRead()]);
  });

  it('refreshes each exact active portal read independently, without touching other keys', async () => {
    renderPortal();
    const active = currentListener();
    renderPortal();
    expect(currentListener()).toBe(active);
    expect(subscribe).toHaveBeenCalledTimes(1);
    expect(unsubscribe).not.toHaveBeenCalled();
    const routes = observePortalRead(routeKey);
    const grants = observePortalRead(grantKey);
    const unaffected = [
      ['routes', workspace], ['portal-routes', otherWorkspace], ['quota-grants', otherWorkspace],
      ['portal-routes', workspace, 'extension'], ['quota-grants', workspace, 'extension'], ['quota-policies'],
      ['portal-routes', workspace], [...routeKey, 'extension'], nextRouteKey,
      ['quota-grants', workspace], [...grantKey, 'extension'], grantPage(nextMember),
      ['quota-grants', 'portal', workspace, member.user_id, 2, 20],
      ['portal-routes', workspace, member.user_id, 2, 200],
      ['portal-routes', otherWorkspace, member.user_id, 1, 200],
    ];
    const otherRead = vi.fn(async () => empty);
    for (const key of unaffected) observe(key, otherRead);
    expect(get).not.toHaveBeenCalled();

    emit(route());
    await vi.advanceTimersByTimeAsync(99);
    expect(get).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(get.mock.calls).toEqual([routeRead()]);
    expect(routes.getCurrentResult().data).toEqual({ ...empty, total: 1 });
    expect(grants.getCurrentResult().data).toEqual(empty);

    emit(grant());
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([routeRead(), grantRead()]);
    expect(grants.getCurrentResult().data).toEqual({ ...empty, total: 1 });
    expect(otherRead).not.toHaveBeenCalled();
    for (const key of unaffected) expect(client.getQueryState(key)?.isInvalidated).toBe(false);
  });

  it('ignores missing, foreign or malformed scope and unrelated event types', async () => {
    renderPortal();
    observePortalRead(routeKey);
    observePortalRead(grantKey);
    const timers = vi.getTimerCount();
    for (const event of [
      route(otherWorkspace), grant(otherWorkspace),
      { ...route(), data: { route_id: 'rule-a' } },
      { ...grant(), data: { grant_id: 'grant-a', action: 'adjusted' } },
      { ...route(), data: { workspace_id: null, route_id: 'rule-a' } },
      { ...grant(), data: { workspace_id: 17, grant_id: 'grant-a' } },
      { ...grant(), data: { workspace_id: workspace, route_id: 'wrong-kind' } },
      { ...route(), data: { workspace_id: workspace, route_id: ' ' } },
      { ...route(), data: Object.create({ workspace_id: workspace, route_id: 'inherited' }) },
      { ...route(), data: null },
      { ...route(), data: 'broken JSON' },
      { ...grant(), data: [{ workspace_id: workspace, grant_id: 'wrapped' }] },
      { ...route(), type: 'route.status' },
      { ...grant(), type: 'quota.policy_changed' },
      { ...route(), type: 'resync.required' },
    ]) emit(event);
    expect(vi.getTimerCount()).toBe(timers);
    await vi.advanceTimersByTimeAsync(200);
    expect(get).not.toHaveBeenCalled();
  });

  it('leaves inactive or disabled queries untouched and never creates absent reads', async () => {
    // Build the unobserved fixture with the test client's cache lifetime
    // first. SSR does not attach the observer that retains it in the browser.
    client.setQueryData(routeKey, empty);
    renderPortal();
    observePortalRead(grantKey, false);
    emit(route());
    emit(grant());
    await vi.advanceTimersByTimeAsync(100);
    expect(client.getQueryState(routeKey)?.isInvalidated).toBe(false);
    expect(client.getQueryState(grantKey)?.isInvalidated).toBe(false);
    client.removeQueries({ queryKey: routeKey, exact: true });
    emit(route());
    await vi.advanceTimersByTimeAsync(100);
    expect(client.getQueryState(routeKey)).toBeUndefined();
    expect(get).not.toHaveBeenCalled();
  });

  it('coalesces duplicates and out-of-order events without retaining per-connection IDs', async () => {
    renderPortal();
    observePortalRead(routeKey);
    observePortalRead(grantKey);
    emit(route(workspace, '41'));
    await vi.advanceTimersByTimeAsync(40);
    emit(route(workspace, '41'));
    emit(grant(workspace, '40'));
    await vi.advanceTimersByTimeAsync(59);
    emit(route(workspace, '1'));
    emit(grant(workspace, '40'));
    expect(get).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(1);
    expect(get.mock.calls).toEqual([routeRead(), grantRead()]);
    emit(route(workspace, '1'));
    emit(grant(workspace, '2'));
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([routeRead(), grantRead(), routeRead(), grantRead()]);
    await vi.advanceTimersByTimeAsync(1000);
    expect(get).toHaveBeenCalledTimes(4);
  });

  it('drops a pending refresh and rejects old callbacks after logout and same-workspace login', async () => {
    renderPortal();
    observePortalRead(routeKey);
    observePortalRead(grantKey);
    const retired = currentListener();
    emit(route());
    // Keep the reads active to distinguish event cleanup from cache removal.
    client.removeQueries({ queryKey: ME_QUERY_KEY, exact: true });
    renderPortal();
    expect(listeners.size).toBe(0);
    expect(unsubscribe).toHaveBeenCalledWith(retired);

    client.setQueryData(ME_QUERY_KEY, nextMember);
    renderPortal();
    observePortalRead(nextRouteKey);
    observePortalRead(grantPage(nextMember));
    expect(currentListener()).not.toBe(retired);
    retired(route());
    retired(grant());
    emit(grant());
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([grantRead()]);
    expect(client.getQueryState(routeKey)?.isInvalidated).toBe(false);
    expect(client.getQueryState(nextRouteKey)?.isInvalidated).toBe(false);
  });

  it('guards the old listener before React commits a same-workspace identity change', async () => {
    renderPortal();
    observePortalRead(routeKey);
    observePortalRead(grantKey);
    const retired = currentListener();
    retired(route());
    client.setQueryData(ME_QUERY_KEY, nextMember);
    retired(grant());
    await vi.advanceTimersByTimeAsync(100);
    expect(get).not.toHaveBeenCalled();
    expect(client.getQueryState(routeKey)?.isInvalidated).toBe(false);

    renderPortal();
    observePortalRead(nextRouteKey);
    expect(currentListener()).not.toBe(retired);
    emit(route());
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([routeRead()]);
    expect(client.getQueryData(routeKey)).toEqual(empty);
    expect(client.getQueryData(nextRouteKey)).toEqual({ ...empty, total: 1 });
  });

  it('treats a cached session that just answered 401 as expired before cleanup', async () => {
    renderPortal();
    observePortalRead(routeKey);
    observePortalRead(grantKey);
    emit(route());
    const expired = new ApiClientError({ code: 'UNAUTHORIZED', status: 401, message: 'Expired fixture' });
    await expect(client.fetchQuery({
      queryKey: ME_QUERY_KEY, queryFn: async () => { throw expired; }, staleTime: 0,
    })).rejects.toBe(expired);
    expect(client.getQueryData(ME_QUERY_KEY)).toEqual(member);
    emit(grant());
    await vi.advanceTimersByTimeAsync(100);
    expect(get).not.toHaveBeenCalled();
    expect(client.getQueryState(routeKey)?.isInvalidated).toBe(false);
    renderPortal();
    expect(listeners.size).toBe(0);
  });

  it('rebinds when the same user changes workspace and clears timers on unmount', async () => {
    renderPortal();
    observePortalRead(routeKey);
    const retired = currentListener();
    retired(route());
    client.setQueryData(ME_QUERY_KEY, { ...member, tenant_id: otherWorkspace });
    renderPortal();
    observePortalRead(['portal-routes', otherWorkspace, member.user_id, 1, 200]);
    observePortalRead(grantPage({ ...member, tenant_id: otherWorkspace }));
    const current = currentListener();
    expect(current).not.toBe(retired);
    retired(route());
    emit(route());
    emit(route(otherWorkspace));
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([routeRead(otherWorkspace)]);

    const timers = vi.getTimerCount();
    current(grant(otherWorkspace));
    expect(vi.getTimerCount()).toBe(timers + 1);
    unmountPortal();
    expect(vi.getTimerCount()).toBe(timers);
    expect(unsubscribe).toHaveBeenCalledWith(current);
    current(grant(otherWorkspace));
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([routeRead(otherWorkspace)]);
  });

  it('does not attach to a session without a workspace', () => {
    client.setQueryData(ME_QUERY_KEY, { ...member, tenant_id: null });
    renderPortal();
    expect(subscribe).not.toHaveBeenCalled();
  });
});
