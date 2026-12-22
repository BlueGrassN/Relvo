import { QueryClient, QueryClientProvider, QueryObserver } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { Children, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import enBilling from '../../locales/en/billing.json';
import enRoutes from '../../locales/en/routes.json';
import enStatus from '../../locales/en/status.json';
import zhBilling from '../../locales/zh/billing.json';
import zhRoutes from '../../locales/zh/routes.json';
import zhStatus from '../../locales/zh/status.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, SessionProvider } from '../auth/useSession';
import { routesPlugin } from '../routes';
import { buildCreatePayload, emptyRouteForm } from '../routes/routeForm';
import type { RouteNodeStatusResponse, RouteResponse, SyncState } from '../routes/routesApi';
import { PortalSyncHistory, createPortalSyncHistory } from './PortalSyncHistory';

vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('@/features/auth/useSession', () => vi.importActual('../auth/useSession'));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe: vi.fn() }) }));
vi.mock('@/components/shared/FormField', () => ({ FormField: () => null }));
vi.mock('@/components/shared/HopChainBadge', () => ({ HopChainBadge: () => null }));
vi.mock('../routes/RoutesPage', () => ({ RoutesPage: () => null }));

const get = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>());
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get },
}));
vi.mock('./PortalSyncHistory', async (load) => {
  const actual = await load<typeof import('./PortalSyncHistory')>();
  return { ...actual, createPortalSyncHistory: vi.fn(actual.createPortalSyncHistory) };
});

const resources = {
  en: { routes: enRoutes, status: enStatus, billing: enBilling },
  zh: { routes: zhRoutes, status: zhStatus, billing: zhBilling },
};
const i18n = createInstance();
const workspace = 'fixture-workspace';
const member: MeResponse = {
  tenant_id: workspace, user_id: 'fixture-member', role: 'user', scopes: [], auth_method: 'session',
};

function route(id: string, workspaceId = workspace): RouteResponse {
  return {
    ...buildCreatePayload({ ...emptyRouteForm(workspaceId), remark: id }),
    id, listen_port_start: 10001, listen_port_end: 10001, lifecycle_state: 'active', traffic_used_bytes: 0,
  };
}

const a = route('fixture-rule-a');
const b = route('fixture-rule-b');
const other = route('fixture-other-workspace-rule', 'fixture-other-workspace');
const earlier = '2026-05-01T10:05:00Z';
const latest = '2026-05-01T03:00:04-08:00';
const latestIso = new Date(latest).toISOString();

function record(rule: RouteResponse, state: SyncState, time = earlier): RouteNodeStatusResponse {
  return {
    route_id: rule.id, node_id: 'fixture-operator-node', state, updated_at: time,
    last_error: 'fixture-private-operator-error', actual_listen_port: 61111, applied_version: 777000,
  };
}

function reply(data: RouteNodeStatusResponse[]) {
  return { data: { data }, response: new Response() };
}

function deferredReply() {
  let resolve!: (value: ReturnType<typeof reply>) => void;
  const promise = new Promise<ReturnType<typeof reply>>((accept) => { resolve = accept; });
  return { promise, resolve };
}

const settleRequest = () => new Promise<void>((resolve) => { setImmediate(resolve); });
const noFetch = vi.fn(() => { throw new Error('Unexpected network access'); });
let client: QueryClient;
const stopObservers: (() => void)[] = [];

function seedRows(rows: RouteResponse[], workspaceId = workspace, userId = member.user_id) {
  const queryKey = ['portal-routes', workspaceId, userId, 1, 200] as const;
  if (!client.getQueryData(queryKey)) {
    // Keep the SSR page alive across awaited history reads, including when
    // a preceding empty render registered a gcTime:0 query for this account.
    const observer = new QueryObserver(client, { queryKey, enabled: false });
    stopObservers.push(observer.subscribe(() => {}));
  }
  client.setQueryData(queryKey, { items: rows, page: 1, per_page: 200, total: rows.length });
}

beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({ lng: 'en', resources });
  await i18n.changeLanguage('en');
  const actual = await vi.importActual<typeof import('./PortalSyncHistory')>('./PortalSyncHistory');
  vi.mocked(createPortalSyncHistory).mockReturnValue(actual.createPortalSyncHistory());
  get.mockReset().mockRejectedValue(new Error('Unexpected GET'));
  noFetch.mockClear();
  vi.stubGlobal('fetch', noFetch);
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(ME_QUERY_KEY, member);
  seedRows([a, b]);
});
afterEach(() => {
  for (const stop of stopObservers.splice(0)) stop();
  client.clear();
  vi.unstubAllGlobals();
  expect(noFetch).not.toHaveBeenCalled();
});

type ControlProps = {
  children?: ReactNode;
  'aria-expanded'?: boolean;
  onClick?: () => void;
  onRefresh?: () => void;
};

function controls(node: ReactNode): ReactElement<ControlProps>[] {
  return Children.toArray(node).flatMap((child): ReactElement<ControlProps>[] =>
    isValidElement<ControlProps>(child) ? [child, ...controls(child.props.children)] : []);
}

// Node-only SSR: use the registered /portal element and invoke the handlers
// of the returned JSX. Successive snapshots share that portal's actual
// in-memory controller, not a preloaded React Query status cache.
function portal() {
  const element = routesPlugin.routes?.find((item) => item.path === '/portal')?.element;
  if (!isValidElement(element) || typeof element.type !== 'function') {
    throw new Error('Missing /portal component');
  }
  const Portal = element.type as () => ReactElement;
  let nodes: ReactElement<ControlProps>[] = [];
  function Capture() {
    const view = Portal();
    nodes = controls(view);
    return view;
  }
  const html = renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <SessionProvider capabilitiesOverride={['routes.create']}><Capture /></SessionProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
  const toggles = nodes.filter((node) => node.type === 'button' && typeof node.props['aria-expanded'] === 'boolean');
  const refresh = nodes.find((node) => node.type === PortalSyncHistory)?.props.onRefresh;
  return { html, toggles, refresh };
}

function toggle(index: number) {
  const button = portal().toggles[index];
  if (!button?.props.onClick) throw new Error('Missing sync disclosure');
  button.props.onClick();
}

function refresh() {
  const handler = portal().refresh;
  if (!handler) throw new Error('Missing sync refresh handler');
  handler();
}

function recordedTime(html: string) {
  return /<time\b[^>]*\bdatetime="([^"]+)"/i.exec(html)?.[1];
}

function expectOnlyReads(...rules: RouteResponse[]) {
  expect(get.mock.calls).toEqual(rules.map((rule) => ['/api/v1/routes/' + rule.id + '/status', undefined]));
}

function expectSelfServiceStillEnabled(view: ReturnType<typeof portal>, routes = enRoutes) {
  for (const label of [routes.actions.create, routes.portal.copyPorts, routes.portal.exportPorts, routes.portal.copyPort]) {
    const button = view.html.match(/<button\b[^>]*>[^<]*<\/button>/g)?.find((markup) => markup.endsWith('>' + label + '</button>'));
    expect(button).toBeDefined();
    expect(button).not.toContain('disabled=');
  }
}

describe('/portal configuration sync records', () => {
  it.each(['en', 'zh'] as const)('loads one rule on demand and localizes only retained aggregates (%s)', async (locale) => {
    await i18n.changeLanguage(locale);
    const { routes } = resources[locale];
    const copy = routes.portal.syncHistory;
    client.setQueryData(['routes', a.id, 'status'], [record(a, 'failed', '2029-01-01T00:00:00Z')]);
    const collapsed = portal();
    expect(collapsed.toggles.map((button) => button.props['aria-expanded'])).toEqual([false, false]);
    expect(collapsed.html).not.toContain(copy.description);
    expectOnlyReads();

    get.mockResolvedValueOnce(reply([
      { ...record(a, 'synced', latest), node_id: 'fixture-node-1' },
      { ...record(a, 'failed'), node_id: 'fixture-node-2' },
      { ...record(a, 'pending'), node_id: 'fixture-node-3' },
      { ...record(a, 'synced'), node_id: 'fixture-node-4' },
      { ...record(a, 'bound'), node_id: 'fixture-node-5' },
      { ...record(a, 'received'), node_id: 'fixture-node-6' },
    ]));
    toggle(0);
    const loading = portal();
    expect(loading.toggles.map((button) => button.props['aria-expanded'])).toEqual([true, false]);
    expect(loading.html).toContain(copy.loading);
    loading.refresh?.();
    expectOnlyReads(a);
    expectSelfServiceStillEnabled(loading, routes);
    await settleRequest();

    const { html } = portal();
    expect(html).toContain(copy.title);
    expect(html).toContain(copy.description);
    expect(html).toContain(copy.updatedAt);
    expect(recordedTime(html)).toBe(latestIso);
    expect(html).not.toContain('2029-01-01');
    const counts = Array.from(html.matchAll(/<dt\b[^>]*>([^<]+)<\/dt><dd\b[^>]*>(\d+)<\/dd>/g),
      ([, label, count]) => [label, count]);
    expect(counts).toEqual([
      [routes.syncState.synced, '2'], [routes.syncState.bound, '1'], [routes.syncState.received, '1'],
      [routes.syncState.pending, '1'], [routes.syncState.failed, '1'],
    ]);
    expect(html).not.toMatch(/fixture-node-\d|fixture-private-operator-error|61111|777000/);
    expectOnlyReads(a);
  });

  it('drops late reads on rule switch, collapse and reopening the same rule', async () => {
    const copy = enRoutes.portal.syncHistory;
    const oldA = deferredReply();
    const oldB = deferredReply();
    const newA = deferredReply();
    get.mockReturnValueOnce(oldA.promise).mockReturnValueOnce(oldB.promise).mockReturnValueOnce(newA.promise);

    toggle(0);
    toggle(1);
    expect(portal().toggles.map((button) => button.props['aria-expanded'])).toEqual([false, true]);
    toggle(1);
    expect(portal().html).not.toContain(copy.description);
    expectOnlyReads(a, b);
    toggle(0);
    oldA.resolve(reply([record(a, 'failed', '2029-01-01T00:00:00Z')]));
    oldB.resolve(reply([record(b, 'failed', '2030-01-01T00:00:00Z')]));
    await settleRequest();
    expect(portal().html).toContain(copy.loading);
    expect(recordedTime(portal().html)).toBeUndefined();

    newA.resolve(reply([record(a, 'synced', latest)]));
    await settleRequest();
    expect(recordedTime(portal().html)).toBe(latestIso);
    toggle(0);
    get.mockResolvedValueOnce(reply([]));
    toggle(0);
    expect(recordedTime(portal().html)).toBeUndefined();
    await settleRequest();
    expect(portal().html).toContain(copy.empty);
    expectOnlyReads(a, b, a, a);
  });

  it('replaces a previous result on explicit refresh and retries errors without exposing their bodies', async () => {
    const copy = enRoutes.portal.syncHistory;
    get.mockResolvedValueOnce(reply([record(a, 'synced', latest)]))
      .mockResolvedValueOnce(reply([record(a, 'synced'), record(b, 'failed')]))
      .mockResolvedValueOnce({
        response: new Response(null, { status: 403 }),
        error: { code: 'FORBIDDEN', message: 'fixture-raw-server-error', request_id: 'fixture-request-id' },
      })
      .mockResolvedValueOnce(reply([]));
    toggle(0);
    await settleRequest();
    expect(recordedTime(portal().html)).toBe(latestIso);

    refresh();
    expect(recordedTime(portal().html)).toBeUndefined();
    await settleRequest();
    const mismatch = portal();
    expect(mismatch.html).toContain(copy.error);
    expect(mismatch.html).toContain(copy.retry);
    expect(recordedTime(mismatch.html)).toBeUndefined();
    expectSelfServiceStillEnabled(mismatch);
    refresh();
    await settleRequest();
    expect(portal().html).toContain(copy.error);
    expect(portal().html).not.toMatch(/fixture-raw-server-error|fixture-request-id/);
    refresh();
    await settleRequest();
    expect(portal().html).toContain(copy.empty);
    expect(recordedTime(portal().html)).toBeUndefined();
    expectOnlyReads(a, a, a, a);
  });

  it('omits a mixed-workspace row without claiming to show or export everything', () => {
    seedRows([a, b, other]);
    const { html, toggles } = portal();
    expect(toggles).toHaveLength(2);
    expect(html).not.toContain(other.id);
    expect(html).not.toContain(enRoutes.actions.copyAllAddresses);
    expect(html).toContain(enRoutes.portal.pagination.copyPorts);
    expect(html).toContain(enRoutes.portal.pagination.exportPage);
    expectOnlyReads();
  });

  it('never renders results in a different account or workspace or on a route removed from My Rules', async () => {
    const description = enRoutes.portal.syncHistory.description;
    get.mockResolvedValueOnce(reply([record(a, 'synced', latest)]));
    toggle(0);
    await settleRequest();
    expect(portal().html).toContain(description);

    seedRows([b, other]);
    expect(portal().html).not.toContain(description);
    seedRows([a, b, other]);
    const nextUserId = 'fixture-new-member';
    client.setQueryData(ME_QUERY_KEY, { ...member, user_id: nextUserId });
    const differentAccount = portal();
    expect(differentAccount.html).not.toContain(description);
    expect(differentAccount.html).not.toContain(a.id);
    expect(differentAccount.toggles).toHaveLength(0);
    expectOnlyReads(a);

    seedRows([a, b, other], workspace, nextUserId);
    get.mockResolvedValueOnce(reply([record(a, 'failed', latest)]));
    toggle(0);
    await settleRequest();
    expect(portal().html).toContain(description);

    const changedWorkspace = 'fixture-next-workspace';
    seedRows([route(a.id, changedWorkspace)], changedWorkspace, nextUserId);
    client.setQueryData(ME_QUERY_KEY, { ...member, user_id: nextUserId, tenant_id: changedWorkspace });
    expect(portal().toggles).toHaveLength(1);
    expect(portal().html).not.toContain(description);
    client.setQueryData(ME_QUERY_KEY, { ...member, tenant_id: null });
    expect(portal().toggles).toHaveLength(0);
    expect(portal().html).not.toContain(description);
    expectOnlyReads(a, a);
  });
});
