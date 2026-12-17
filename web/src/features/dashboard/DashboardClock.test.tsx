import { QueryClient, QueryClientProvider, type QueryKey } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { Children, isValidElement, useState, type ComponentProps, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import common from '../../locales/en/common.json';
import settings from '../../locales/en/settings.json';
import type { RouteRollupRow } from './aggregate';
import { DashboardPage } from './DashboardPage';
import { dashboardKeys, type AggregatedRollups, type QuotaGrant, type RouteRow } from './dashboardApi';
import { OverviewCard } from './OverviewCard';
import type { TrafficChartProps } from './TrafficChart';

const shell = vi.hoisted(() => ({
  workspace: 'workspace-a',
  viewMode: 'portal' as 'portal' | 'admin',
  role: 'user' as string | undefined,
}));
const noTransport = vi.hoisted(() => vi.fn(() => { throw new Error('Unexpected dashboard request'); }));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe: () => () => {} }) }));
vi.mock('@/app/shellContext', () => ({
  useShellContext: () => ({ viewMode: shell.viewMode, registerPaletteCommand: () => () => {} }),
}));
vi.mock('@/features/auth/useSession', () => ({
  useSession: () => ({ me: { tenant_id: shell.workspace, role: shell.role, scopes: ['diag:run'] } }),
}));
vi.mock('../../api/client', () => ({
  apiClient: { GET: noTransport }, unwrapApiData: noTransport, isApiClientError: noTransport,
}));
vi.mock('./NodeMonthlyTable', () => ({ NodeMonthlyTable: () => null }));
vi.mock('./TrafficChart', () => ({
  TrafficChart: ({ error, points, footnote }: TrafficChartProps) => (
    <div data-chart-error={String(error)} data-chart-points={points.length}>{footnote}</div>
  ),
}));

const before = Date.parse('2026-06-30T23:59:59.999Z');
const expiresAt = '2026-07-01T00:00:00.001Z';
const after = Date.parse(expiresAt);
const workspaceA = 'workspace-a';
const workspaceB = 'workspace-b';
const routeId = 'route-a';
const routesKey = [...dashboardKeys.routes, workspaceA];
const grantsKey = [...dashboardKeys.grants, workspaceA];
const failedRouteId = 'failed-route';
const routeIdsKey = [routeId, failedRouteId].join(',');
const cardsKey = [...dashboardKeys.rollups, 'day30', routeIdsKey + '|'];

function day(bucket_start: string, billed_bytes: number, wire_bytes: number): RouteRollupRow {
  return { route_id: routeId, bucket_type: 'day', bucket_start, billed_bytes, wire_bytes, raw_in_bytes: 0, raw_out_bytes: 0 };
}

const routes = {
  items: [routeId, failedRouteId].map((id): RouteRow => ({
    id, remark: 'Fixture route', lifecycle_state: 'active', traffic_used_bytes: 0,
  })),
  total: 2,
};
const grants = {
  items: [
    { id: 'expiring', workspace_id: workspaceA, total_bytes: 101, used_bytes: 21, expires_at: expiresAt },
    { id: 'remaining', workspace_id: workspaceA, total_bytes: 27, used_bytes: 5 },
  ] satisfies QuotaGrant[],
  total: 2,
};
const rollups: AggregatedRollups = {
  routeRows: [
    day('2026-06-01T00:00:00Z', 64, 99), // leaves the trailing 30-day window
    day('2026-06-23T00:00:00Z', 24, 36), // stays in the window
    day('2026-06-30T00:00:00Z', 10, 12), // UTC today becomes yesterday
  ],
  nodeRows: [],
  attemptedRoutes: 2,
  attemptedNodes: 0,
  failedRoutes: 1,
  failedNodes: 0,
  forbiddenNodes: 0,
  failedEntities: 1,
  truncatedRoutes: 0,
  truncatedNodes: 0,
};

const i18n = createInstance();
let client: QueryClient;

beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({ lng: 'en', resources: { en: { common, settings } } });
  noTransport.mockClear();
  vi.stubGlobal('fetch', noTransport);
  vi.useFakeTimers({ now: before, toFake: ['Date'] });
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  shell.workspace = workspaceA;
  shell.viewMode = 'portal';
  shell.role = 'user';
  client.setQueryData(routesKey, routes, { updatedAt: before });
  client.setQueryData(cardsKey, rollups, { updatedAt: before });
  client.setQueryData(grantsKey, grants, { updatedAt: before });
});

afterEach(() => {
  client.clear();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  expect(noTransport).not.toHaveBeenCalled();
});

function refreshSameShape<T>(key: QueryKey, data: T) {
  const cached = client.getQueryData(key);
  const count = client.getQueryState(key)?.dataUpdateCount ?? 0;
  const next = structuredClone(data);
  expect(next).not.toBe(cached);
  client.setQueryData(key, next, { updatedAt: after });
  expect(client.getQueryData(key)).toBe(cached);
  expect(client.getQueryState(key)).toMatchObject({ dataUpdatedAt: after, dataUpdateCount: count + 1 });
}

type CardProps = ComponentProps<typeof OverviewCard>;

function viewCards(tree: ReactNode): CardProps[] {
  return Children.toArray(tree).flatMap((node): CardProps[] => {
    if (!isValidElement<CardProps & { children?: ReactNode }>(node)) return [];
    return node.type === OverviewCard ? [node.props] : viewCards(node.props.children);
  });
}

function values(cards: CardProps[]) {
  const read = (title: string) => {
    const card = cards.find((value) => value.title === title);
    if (!card) throw new Error('Missing card: ' + title);
    return [card.value, card.sub];
  };
  return {
    today: read(settings.dashboard.cards.trafficToday),
    days: read(settings.dashboard.cards.traffic30d),
    quota: read(settings.dashboard.cards.quotaRemaining),
  };
}

// Use render-phase replays, like RouteWizard.steps.test.tsx, to preserve the
// page's real hooks and memo dependencies between snapshots in Node SSR.
// This forces renders; it does not simulate browser observer notifications.
function renderDashboard(...updates: (() => void)[]) {
  const snapshots: ReturnType<typeof values>[] = [];
  function Driver() {
    const [step, advance] = useState(0);
    const view = DashboardPage();
    const cards = viewCards(view);
    if (shell.viewMode === 'admin' && shell.role === 'super_admin' &&
        client.getQueryData<typeof routes>(routesKey)?.total === 0 &&
        client.getQueryData<{ total: number }>(dashboardKeys.nodes)?.total === 0) {
      expect(cards).toHaveLength(0);
    } else {
      snapshots[step] = values(cards);
    }
    const update = updates[step];
    if (update) {
      update();
      advance(step + 1);
    }
    return view;
  }
  const html = renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={client}><MemoryRouter><Driver /></MemoryRouter></QueryClientProvider>
    </I18nextProvider>,
  );
  return { html, snapshots };
}

const original = {
  today: ['10 B', 'wire: 12 B'],
  days: ['98 B', 'wire: 147 B'],
  quota: ['102 B', '2 grants'],
};
const quotaAfter = ['22 B', '2 grants'];

describe('dashboard successful refresh clocks', () => {
  it('updates both traffic windows and grant expiry on their own same-shape successes', () => {
    const { html, snapshots } = renderDashboard(
      () => { vi.setSystemTime(after); refreshSameShape(routesKey, routes); },
      () => refreshSameShape(grantsKey, grants),
      () => refreshSameShape(cardsKey, rollups),
    );
    expect(snapshots).toEqual([
      original,
      original,
      { ...original, quota: quotaAfter },
      { today: ['—', settings.dashboard.states.empty], days: ['34 B', 'wire: 48 B'], quota: quotaAfter },
    ]);
    expect(html).toContain(settings.dashboard.states.partialRollups.replace('{{failed}}', '1').replace('{{truncated}}', '0'));
  });

  it('uses cached success instants and does not carry them to an uncached workspace', () => {
    vi.setSystemTime(after);
    const { snapshots } = renderDashboard(
      () => { shell.workspace = workspaceB; },
      () => { refreshSameShape(cardsKey, rollups); refreshSameShape(grantsKey, grants); },
    );
    const pending = {
      today: ['…', settings.dashboard.states.loading],
      days: ['…', settings.dashboard.states.loading],
      quota: ['—', undefined],
    };
    expect(snapshots).toEqual([original, pending, pending]);
  });

  it('leaves the last success clocks and existing card states intact after a failed refetch', async () => {
    vi.setSystemTime(after);
    const fail = async (queryKey: QueryKey) => {
      await expect(client.fetchQuery({
        queryKey, queryFn: async () => { throw new Error('Synthetic refetch failure'); },
      })).rejects.toThrow('Synthetic refetch failure');
      expect(client.getQueryState(queryKey)?.dataUpdatedAt).toBe(before);
    };
    await fail(cardsKey);
    await fail(grantsKey);
    const error = settings.dashboard.states.error;
    expect(renderDashboard().snapshots).toEqual([
      { today: ['—', error], days: ['—', error], quota: ['102 B', error] },
    ]);
  });
});

const nodeId = 'node-a';

function seedAdminRollups(idsKey: string, data: AggregatedRollups) {
  shell.viewMode = 'admin';
  client.setQueryData(dashboardKeys.nodes, { items: [{ id: nodeId, status: 'online' }], total: 1 });
  client.setQueryData([...dashboardKeys.rollups, 'day30', `${idsKey}|${nodeId}`], {
    ...data, attemptedNodes: 1,
  }, { updatedAt: before });
}

describe('dashboard rollup availability', () => {
  it.each([
    { name: 'all failed', failed: 2, rows: [], card: ['—', settings.dashboard.states.error], chartError: true },
    { name: 'partial, without samples', failed: 1, rows: [], card: ['—', settings.dashboard.states.empty], chartError: false },
    { name: 'successfully empty', failed: 0, rows: [], card: ['—', settings.dashboard.states.empty], chartError: false },
    { name: 'observed zero', failed: 0, rows: [day('2026-06-30T00:00:00Z', 0, 0)], card: ['0 B', 'wire: 0 B'], chartError: false },
  ])('renders rule traffic as $name', ({ failed, rows, card, chartError }) => {
    client.setQueryData(cardsKey, {
      ...rollups, routeRows: rows, failedRoutes: failed, failedEntities: failed,
    }, { updatedAt: before });
    const { html, snapshots } = renderDashboard();
    expect(snapshots[0]).toEqual({ ...original, today: card, days: card });
    expect(html).toContain(`data-chart-error="${chartError}" data-chart-points="${rows.length}"`);
    expect(html.includes('Some traffic data is unavailable')).toBe(failed > 0);
  });

  it('keeps a successful NIC sample when every rule rollup failed', () => {
    seedAdminRollups(routeIdsKey, {
      ...rollups, routeRows: [], failedRoutes: 2, failedEntities: 2,
      nodeRows: [{
        node_id: nodeId, bucket_type: 'day', bucket_start: '2026-06-30T00:00:00Z',
        nic_rx_bytes: 2, nic_tx_bytes: 3, counted_quota_bytes: 5,
      }],
    });
    const { html, snapshots } = renderDashboard();
    const unavailable = ['—', settings.dashboard.states.error];
    expect(snapshots[0]).toEqual({ ...original, today: unavailable, days: unavailable });
    expect(html).toContain('data-chart-error="false" data-chart-points="1"');
  });

  it.each([
    { name: 'known non-operator denial', role: 'admin', forbiddenNodes: 1, chartError: false },
    { name: 'operator denial', role: 'super_admin', forbiddenNodes: 1, chartError: true },
    { name: 'identity unavailable', role: undefined, forbiddenNodes: 1, chartError: true },
    { name: 'unexpected node failure', role: 'admin', forbiddenNodes: 0, chartError: true },
  ])('handles $name without turning it into rule traffic', ({ role, forbiddenNodes, chartError }) => {
    shell.role = role;
    client.setQueryData(routesKey, { items: [], total: 0 });
    seedAdminRollups('', {
      ...rollups, routeRows: [], attemptedRoutes: 0, failedRoutes: 0,
      failedNodes: 1, forbiddenNodes, failedEntities: 1,
    });
    const { html, snapshots } = renderDashboard();
    const empty = ['—', settings.dashboard.states.empty];
    expect(snapshots[0]).toEqual({ ...original, today: empty, days: empty });
    expect(html).toContain(`data-chart-error="${chartError}" data-chart-points="0"`);
    expect(html.includes('Some traffic data is unavailable')).toBe(chartError);
  });
});

describe('overview navigation by perspective', () => {
  it('presents setup for the admin console only after the empty lists load', () => {
    shell.viewMode = 'admin';
    shell.role = 'super_admin';
    const empty = { total: 0, items: [] };
    client.setQueryData(routesKey, empty);
    expect(renderDashboard().html).not.toContain(settings.dashboard.start.node);
    client.setQueryData(dashboardKeys.nodes, empty);
    const { html } = renderDashboard();
    expect(html).toContain(settings.dashboard.start.node);
    expect(html).toContain('href="/nodes?create=1"');
    expect(html).not.toContain('data-chart-error');
    expect(html).not.toContain('/nodes?tab=groups');
    expect(html).not.toContain(settings.dashboard.rules.total);
  });

  it('hides cached operator data and operator actions in the portal', () => {
    client.setQueryData(dashboardKeys.nodes, {
      total: 1, items: [{ id: 'operator', name: 'operator-only', status: 'paused_quota' }],
    });
    client.setQueryData(routesKey, { items: [], total: 0 });
    const { html } = renderDashboard();
    expect(html).not.toContain('operator-only');
    for (const url of ['/nodes', '/routes', '/diag']) expect(html).not.toContain(`href="${url}"`);
    for (const url of ['/portal', '/account/security', '/status']) expect(html).toContain(`href="${url}"`);
  });

  it('shows the configured alert threshold and observed usage separately', () => {
    client.setQueryData(routesKey, {
      total: 1, items: [{
        id: routeId, remark: 'A', lifecycle_state: 'active', traffic_used_bytes: 42,
        traffic_limit_bytes: 100, traffic_alert_pct: 40,
      }],
    });
    client.setQueryData(grantsKey, { items: grants.items.slice(1), total: 1 });
    const { html } = renderDashboard();
    expect(html).toContain('1 route total');
    expect(html).toContain('1 grant<');
    expect(html).toContain('42% used (alert at 40%)');
    expect(html).toContain(settings.dashboard.rules.title);
    expect(html).not.toContain(settings.dashboard.start.title);
  });
});
