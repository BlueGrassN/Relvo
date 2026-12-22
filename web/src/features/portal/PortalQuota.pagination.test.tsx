import { QueryClient, QueryObserver, type QueryKey } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import type { ComponentProps, ReactElement } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { PanelEventListener } from '../../app/PanelEvents';
import enBilling from '../../locales/en/billing.json';
import enCommon from '../../locales/en/common.json';
import enRoutes from '../../locales/en/routes.json';
import zhBilling from '../../locales/zh/billing.json';
import zhCommon from '../../locales/zh/common.json';
import zhRoutes from '../../locales/zh/routes.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY } from '../auth/useSession';
import { QuotaPagination } from '../routes/QuotaPagination';
import { RouteWizard } from '../routes/RouteWizard';
import type { QuotaPolicyResponse, RouteResponse } from '../routes/routesApi';
import { PortalQuota, QuotaControls } from './PortalQuota';
import { click, controls, renderPortal, type Controls, type Step } from './portalTestDriver';

const get = vi.hoisted(() => vi.fn());
const listeners = new Set<PanelEventListener>();
const subscribe = (listener: PanelEventListener) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};
vi.mock('react', async (load) => ({ ...await load<typeof import('react')>(), useLayoutEffect: vi.fn() }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('@/features/auth/useSession', () => ({
  useSession: () => ({ status: 'authenticated', me: client.getQueryData(ME_QUERY_KEY), error: null, capabilities: ['routes.create'] }),
}));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe }) }));
vi.mock('@/components/shared/FormField', () => ({ FormField: () => null }));
vi.mock('@/components/shared/HopChainBadge', () => ({ HopChainBadge: () => null }));
vi.mock('../routes/RoutesPage', () => ({ RoutesPage: () => null }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(), apiClient: { GET: get },
}));

const resources = {
  en: { billing: enBilling, common: enCommon, routes: enRoutes },
  zh: { billing: zhBilling, common: zhCommon, routes: zhRoutes },
};
const i18n = createInstance();
const workspace = 'fixture-workspace';
const member: MeResponse = { user_id: 'member', tenant_id: workspace, role: 'user', auth_method: 'session', scopes: [] };
const lists = ['grants', 'policies'] as const;
type List = (typeof lists)[number];
const key = (list: List, page = 1, who = member) =>
  ['quota-' + list, 'portal', who.tenant_id, who.user_id, page, 20] as const;
const request = (list: List, page: number) => [
  '/api/v1/quota-' + list, {
    params: { query: { ...(list === 'grants' ? { workspace_id: workspace } : {}), page, per_page: 20 } },
    signal: expect.any(AbortSignal),
  },
];
const grant = (n: number) => ({
  id: 'grant-' + n, workspace_id: workspace, read_only: false, policy_id: 'policy-' + n, total_bytes: 1000, used_bytes: 1000 - n,
});
const policy = (n: number): QuotaPolicyResponse => ({
  id: 'policy-' + n, name: 'Policy ' + n, traffic_limit_bytes: 500,
  max_rules: 10, max_ports: 5, allow_udp: true, allow_direct: true, reset_cycle: 'none', cutoff_mode: 'hard_cut',
  allowed_ingress_group_ids: [], allowed_egress_group_ids: [],
});
function data(list: List, page = 1, total = 201) {
  const start = (page - 1) * 20;
  const items = Array.from({ length: Math.min(20, total - start) }, (_, i) =>
    list === 'grants' ? grant(start + i + 1) : policy(start + i + 1));
  return { page, items, per_page: 20, total };
}
const ok = (value: unknown) => ({ data: { data: value }, response: new Response() });
const cleanups: (() => void)[] = [];
let client: QueryClient;
const render = (...steps: Step[]) => renderPortal(client, i18n, cleanups, ...steps);
function read(nodes: Controls, list: List) {
  const section = nodes.find((node) => node.type === PortalQuota) as ReactElement<ComponentProps<typeof PortalQuota>>;
  return section.props[list];
}
function press(list: List, label: string): Step {
  return (nodes) => {
    const source = read(nodes, list);
    const buttons = QuotaControls({ read: source });
    if (!buttons) throw new Error('Missing quota controls');
    const view = buttons.type === QuotaPagination ? QuotaPagination({ pager: source.pager }) : buttons;
    click(label)(controls(view));
  };
}
const toLast = (list: List) => press(list, enBilling.quota.pagination.last);
function emit() {
  listeners.forEach((listener) => listener({
    type: 'quota.grant_changed', data: { workspace_id: workspace, grant_id: 'grant-201' }, lastEventId: '1',
  }));
}
function holdRead() {
  let release!: (response: ReturnType<typeof ok>) => void;
  get.mockReturnValueOnce(new Promise<ReturnType<typeof ok>>((resolve) => { release = resolve; }));
  return release;
}
function observe(queryKey: QueryKey) {
  const queryFn = client.getQueryCache().find({ queryKey, exact: true })?.options.queryFn;
  if (typeof queryFn !== 'function') throw new Error('Missing portal quota query');
  const observer = new QueryObserver(client, { queryKey, queryFn, staleTime: Infinity, refetchOnMount: false });
  cleanups.push(observer.subscribe(() => {}));
  return observer;
}
beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({ lng: 'en', resources });
  await i18n.changeLanguage('en');
  client = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnMount: false, gcTime: Infinity } } });
  client.setQueryData(ME_QUERY_KEY, member);
  for (const list of lists) client.setQueryData(key(list), data(list));
  get.mockReset().mockRejectedValue(new Error('Unexpected GET'));
  // React Query applies these options after navigation in a passive effect, absent in Node SSR.
  const optimistic = QueryObserver.prototype.getOptimisticResult;
  vi.spyOn(QueryObserver.prototype, 'getOptimisticResult').mockImplementation(function (this: QueryObserver, options) {
    this.setOptions(options);
    return optimistic.call(this, options);
  });
});
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
  client.clear();
  expect(listeners.size).toBe(0);
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('member ingress grant selection', () => {
  const entry = { id: 'route', workspace_id: workspace, lifecycle_state: 'active',
    ingress_group_id: '13333333-1111-4111-8111-111111111111', listen_port_start: 12345, listen_port_end: 12345,
    targets: [{ host: 'example.test', port: 443 }], hops: [], tags: [], protocol: 'tcp', matcher_type: 'port' };
  function seed(total: number) {
    const pages = Array.from({ length: Math.ceil(total / 20) }, (_, i) => {
      const page = i + 1;
      const items = Array.from({ length: Math.min(20, total - i * 20) }, (_, j) => {
        const n = i * 20 + j + 1;
        return { ...grant(n), expires_at: n === total ? null : '2001-01-01T00:00:00Z' };
      });
      return { items, total, page, per_page: 20 };
    });
    client.setQueryData(['portal-routes', workspace, member.user_id, 1, 200],
      { items: [entry], total: 1, page: 1, per_page: 200 });
    client.setQueryData(key('policies'), { items: [policy(total)], total: 1, page: 1, per_page: 20 });
    client.setQueryData(key('grants'), pages[0]);
    return pages;
  }
  const open = (visible: number) => {
    const { nodes } = render(...visible > 1 ? [toLast('grants')] : [], click(enRoutes.actions.create));
    const wizard = nodes.find(node => node.type === RouteWizard) as ReactElement<ComponentProps<typeof RouteWizard>>;
    expect(read(nodes, 'grants').pager.page).toBe(visible);
    return wizard.props.memberIngress;
  };
  function collectionKey(visible: number) {
    const queries = client.getQueryCache().findAll({ queryKey: [...key('grants', visible), 'ingress'] });
    return queries.at(-1)?.queryKey;
  }

  it.each([[20, 1], [21, 1], [41, 1], [41, 3]])('finds the last of %i grants while viewing page %i', async (total, visible) => {
    const pages = seed(total);
    if (visible > 1) client.setQueryData(key('grants', visible), pages[visible - 1]);
    const pending = open(visible);
    const remaining = pages.filter(data => data.page !== visible);
    if (remaining.length) {
      expect(pending?.reason).toBe('loading');
      for (const page of remaining) get.mockResolvedValueOnce(ok(page));
      await observe(collectionKey(visible)!).refetch();
    } else expect(collectionKey(visible)).toBeUndefined();
    expect(open(visible)).toMatchObject({ routes: [entry], allowUdp: true });
    expect(get.mock.calls).toEqual(remaining.map(({ page }) => request('grants', page)));
    if (remaining.length) {
      // A refresh can change off-page grants while leaving the visible rows identical.
      client.setQueryData(key('grants', visible), pages[visible - 1]);
      expect(open(visible)?.reason).toBe('loading');
    }
  });

  it.each(['duplicate', 'foreign', 'changed total', 'short page'] as const)('offers retry on a %s without using partial grants', async fault => {
    const [first, second] = seed(21);
    if (fault === 'duplicate') second.items[0].id = first.items[0].id;
    if (fault === 'foreign') second.items[0].workspace_id = 'other';
    if (fault === 'changed total') second.total++;
    if (fault === 'short page') second.items = [];
    expect(open(1)?.reason).toBe('loading');
    get.mockResolvedValueOnce(ok(second));
    await observe(collectionKey(1)!).refetch();
    expect(open(1)).toMatchObject({ reason: 'readError', retry: expect.any(Function), routes: [] });
  });
});

describe('portal quota server pages', () => {
  it.each(['en', 'zh'] as const)('shows both labeled controls in %s and pages each independently', async (locale) => {
    await i18n.changeLanguage(locale);
    const { billing, common } = resources[locale];
    const { pagination } = billing.quota;
    const { html } = render();
    for (const list of lists) {
      expect(html).toContain('aria-label="' + pagination[list] + '"');
      client.setQueryData(key(list, 2), data(list, 2));
    }
    expect(html).not.toContain(billing.quota.write.adjust);
    expect(html).toContain(common.table.nextPage);
    const changed = render(press('grants', common.table.nextPage), press('policies', common.table.nextPage),
      press('grants', common.table.previousPage));
    expect(read(changed.nodes, 'grants').pager.page).toBe(1);
    expect(read(changed.nodes, 'policies').pager.page).toBe(2);
    expect(changed.html).toContain('Policy 21');
    expect(changed.html).not.toContain('Policy 20');
    expect(get).not.toHaveBeenCalled();
  });

  it.each(lists)('requests only page 11 for the 201st %s record', async (list) => {
    const other = list === 'grants' ? 'policies' : 'grants';
    const tail = key(list, 11);
    expect(client.getQueryState(tail)).toBeUndefined();
    const pending = render(toLast(list));
    expect(pending.html).toContain(enBilling.portalQuota[list].pending);
    expect(read(pending.nodes, other).pager.page).toBe(1);
    expect(read(pending.nodes, list).items).toHaveLength(0);
    expect(client.getQueryCache().findAll({ queryKey: ['quota-' + list] }).map((q) => q.queryKey))
      .toEqual([key(list), tail]);
    get.mockResolvedValueOnce(ok(data(list, 11)));
    await observe(tail).refetch();
    expect(get.mock.calls).toEqual([request(list, 11)]);
    const loaded = render(toLast(list));
    expect(loaded.html).toContain('Page 11 of 11, 201 rows');
    expect(loaded.html).toContain(list === 'grants' ? '<dd>201 B</dd>' : 'Policy 201');
    expect(loaded.html).not.toContain(list === 'grants' ? '<dd>20 B</dd>' : '>Policy 20<');
    expect(read(loaded.nodes, other).items).toHaveLength(20);
    expect(render(toLast(list), press(list, enBilling.quota.pagination.first)).html).not.toContain('Page 11 of');
  });

  it.each(lists)('retreats directly from a removed %s tail, including removal of the full list', (list) => {
    const other = list === 'grants' ? 'policies' : 'grants';
    for (const total of [200, 24, 0]) {
      const last = Math.max(1, Math.ceil(total / 20));
      client.setQueryData(key(list, 11), data(list, 11));
      const result = render(toLast(list), () => {
        client.setQueryData(key(list, 11), data(list, 11, total));
        client.setQueryData(key(list, last), data(list, last, total));
      });
      expect(read(result.nodes, list).pager.page).toBe(last);
      expect(read(result.nodes, list).kind).toBe(total ? 'ready' : 'empty');
      expect(read(result.nodes, other).pager.page).toBe(1);
      expect(result.html.includes(enBilling.portalQuota[list].empty)).toBe(!total);
      expect(result.html).not.toContain('Page 11 of');
    }
  });

  it.each(lists)('keeps the other list usable and retries the failed %s page in place', async (list) => {
    const other = list === 'grants' ? 'policies' : 'grants';
    const tail = key(list, 11);
    client.setQueryData(tail, data(list, 11));
    client.setQueryData(key(other, 2), data(other, 2));
    await expect(client.fetchQuery({
      queryKey: tail, queryFn: async () => { throw new Error('internal fixture'); },
    })).rejects.toThrow('internal fixture');
    const failed = render(toLast(list), press(other, enCommon.table.nextPage));
    expect(failed.html).toContain(enBilling.portalQuota[list].unavailable);
    expect(failed.html).toContain(enCommon.actions.reload);
    expect(failed.html).not.toContain('internal fixture');
    expect(read(failed.nodes, list).items).toHaveLength(0);
    expect(read(failed.nodes, other).pager.page).toBe(2);
    get.mockResolvedValueOnce(ok(data(list, 11)));
    render(toLast(list), press(list, enCommon.actions.reload));
    await new Promise((resolve) => setImmediate(resolve));
    expect(get.mock.calls).toEqual([request(list, 11)]);
    expect(read(render(toLast(list)).nodes, list).kind).toBe('ready');
  });

  it('rejects foreign or unscoped balances, repeated IDs and mismatched response pages', () => {
    for (const change of [
      { items: [{ ...grant(1), workspace_id: 'other' }] }, { items: [{ id: 'only-an-id' }] },
      { items: [grant(1), grant(1)] }, { page: 2 }, { per_page: 200 }, { total: 19 },
    ]) {
      client.setQueryData(key('grants'), { ...data('grants'), ...change });
      const { html } = render();
      expect(html).toContain(enBilling.portalQuota.grants.unavailable);
      expect(html).not.toContain(enBilling.portalQuota.remaining);
      expect(html).toContain('Policy 20');
    }
  });

  it('resets both pages across user and workspace changes and retires old callbacks', () => {
    for (const list of lists) client.setQueryData(key(list, 11), data(list, 11));
    let retired: (() => void) | undefined;
    const changed: Step = (nodes) => {
      for (const list of lists) {
        expect(read(nodes, list).pager.page).toBe(1);
        expect(read(nodes, list).items).toHaveLength(0);
      }
      retired?.();
    };
    const { nodes } = render(toLast('grants'), toLast('policies'), (nodes) => {
      const previous = read(nodes, 'policies').pager;
      retired = () => { previous.go(2); previous.reload(); };
      client.setQueryData(ME_QUERY_KEY, { ...member, user_id: 'another-member' });
    }, changed, () => { client.setQueryData(ME_QUERY_KEY, { ...member, tenant_id: 'other-workspace' }); },
    changed, () => { client.setQueryData(ME_QUERY_KEY, member); });
    for (const list of lists) expect(read(nodes, list).pager.page).toBe(1);
    expect(get).not.toHaveBeenCalled();
  });

  it.each(['stream event', 'route save'])('rechecks a pending first grant read after a %s', async (source) => {
    vi.useFakeTimers();
    const tail = key('grants', 11);
    const release = holdRead();
    get.mockResolvedValueOnce(ok(data('grants', 11, 24)));
    const { nodes } = render(toLast('grants'), click(enRoutes.actions.create));
    observe(tail);
    expect(client.getQueryData(tail)).toBeUndefined();
    if (source === 'stream event') emit();
    else nodes.find((node) => node.type === RouteWizard)?.props.onSaved?.({} as RouteResponse);
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([request('grants', 11)]);

    release(ok(data('grants', 11)));
    await vi.advanceTimersByTimeAsync(1000);
    expect(get.mock.calls).toEqual([request('grants', 11), request('grants', 11)]);
    expect(client.getQueryData(tail)).toEqual(data('grants', 11, 24));
    const recovered = render(toLast('grants'));
    expect(read(recovered.nodes, 'grants').pager.page).toBe(2);
    expect(read(recovered.nodes, 'policies').pager.page).toBe(1);
  });

  it('coalesces hints during slow reads without starving the active grant request', async () => {
    vi.useFakeTimers();
    const first = holdRead();
    const second = holdRead();
    get.mockResolvedValueOnce(ok(data('grants', 11, 204)));
    const { nodes } = render(toLast('grants'), click(enRoutes.actions.create));
    const observer = observe(key('grants', 11));
    const burst = async () => {
      for (let i = 0; i < 4; i++) {
        emit();
        await vi.advanceTimersByTimeAsync(100);
      }
    };
    await burst();
    nodes.find((node) => node.type === RouteWizard)?.props.onSaved?.({} as RouteResponse);
    first(ok(data('grants', 11)));
    await vi.advanceTimersByTimeAsync(1);
    await burst();
    expect(get).toHaveBeenCalledTimes(2);
    expect(get.mock.calls[1][1].signal.aborted).toBe(false);
    second(ok(data('grants', 11, 202)));
    await vi.advanceTimersByTimeAsync(1000);
    expect(get).toHaveBeenCalledTimes(3);
    expect(observer.getCurrentResult().data).toEqual(data('grants', 11, 204));
  });

  it('drops a queued grant refresh if the cached account changes before the read settles', async () => {
    vi.useFakeTimers();
    const release = holdRead();
    render(toLast('grants'));
    observe(key('grants', 11));
    emit();
    await vi.advanceTimersByTimeAsync(100);
    client.setQueryData(ME_QUERY_KEY, { ...member, user_id: 'another-member' });
    release(ok(data('grants', 11)));
    await vi.advanceTimersByTimeAsync(1000);
    expect(get).toHaveBeenCalledTimes(1);
    expect(client.getQueryData(key('grants', 11))).toBeUndefined();
    expect(client.getQueryState(key('grants', 11))?.errorUpdateCount).toBe(1);
  });

  it('refreshes only the visible grant page after stream events and route saves', async () => {
    vi.useFakeTimers();
    client.setQueryData(key('grants', 11), data('grants', 11));
    get.mockResolvedValue(ok(data('grants', 11)));
    let saved: ((route: RouteResponse) => void) | undefined;
    render(click(enRoutes.actions.create), (nodes) => {
      observe(key('grants'));
      observe(key('policies'));
      saved = nodes.find((node) => node.type === RouteWizard)?.props.onSaved;
      emit();
      read(nodes, 'grants').pager.go(11);
    }, () => { observe(key('grants', 11)); });
    await vi.advanceTimersByTimeAsync(100);
    expect(get).not.toHaveBeenCalled();
    emit();
    await vi.advanceTimersByTimeAsync(100);
    expect(get.mock.calls).toEqual([request('grants', 11)]);
    saved?.({} as RouteResponse);
    await vi.advanceTimersByTimeAsync(1);
    expect(get.mock.calls).toEqual([request('grants', 11), request('grants', 11)]);
  });
});
