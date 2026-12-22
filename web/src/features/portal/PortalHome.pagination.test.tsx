import { QueryClient, QueryObserver, type QueryKey } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError, type PanelStreamEvent } from '../../api/client';
import type { PanelEventListener } from '../../app/PanelEvents';
import enBilling from '../../locales/en/billing.json';
import enRoutes from '../../locales/en/routes.json';
import enStatus from '../../locales/en/status.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, type SessionContextValue } from '../auth/useSession';
import { button, click, renderPortal, type Controls, type Step } from './portalTestDriver';
import { RouteWizard } from '../routes/RouteWizard';
import { buildCreatePayload, emptyRouteForm } from '../routes/routeForm';
import type { PageResponse, RouteResponse } from '../routes/routesApi';
const get = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>());
const listeners = new Set<PanelEventListener>();
const subscribe = (listener: PanelEventListener) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};
vi.mock('react', async (load) => ({ ...await load<typeof import('react')>(), useLayoutEffect: vi.fn() }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '', apiBasePath: '/api/v1' }) }));
vi.mock('@/features/auth/useSession', async () => ({
  ...await vi.importActual<typeof import('../auth/useSession')>('../auth/useSession'),
  useSession: () => currentSession(),
}));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe }) }));
vi.mock('@/components/shared/FormField', () => ({ FormField: () => null }));
vi.mock('@/components/shared/HopChainBadge', () => ({ HopChainBadge: () => null }));
vi.mock('../routes/RoutesPage', () => ({ RoutesPage: () => null }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(), apiClient: { GET: get },
}));
const workspace = 'fixture-workspace';
const member: MeResponse = { user_id: 'fixture-user', tenant_id: workspace, role: 'user', auth_method: 'session', scopes: [] };
const grantsKey = ['quota-grants', 'portal', workspace, member.user_id, 1, 20] as const;
const key = (page: number, who = member) => ['portal-routes', who.tenant_id, who.user_id, page, 200] as const;
const request = (page: number) => ['/api/v1/routes', { params: { query: { workspace_id: workspace, page, per_page: 200 } } }];
const groupHost = 'group.example.invalid';
const nodeHost = '2001:db8::1';
const pg = enRoutes.portal.pagination;
const i18n = createInstance();
const noFetch = vi.fn(() => { throw new Error('Unexpected network access'); });
const cleanups: (() => void)[] = [];
let client: QueryClient;
function currentSession(): SessionContextValue {
  const me = client.getQueryData<MeResponse>(ME_QUERY_KEY) ?? null;
  return {
    me, status: me ? 'authenticated' : 'unauthenticated', error: null, sessionExpired: false,
    hasHadSession: true, capabilities: ['routes.create'], login: vi.fn(), logout: vi.fn(),
  };
}
function row(n: number, workspaceId = workspace): RouteResponse {
  const port = 10_000 + n;
  return {
    ...buildCreatePayload({ ...emptyRouteForm(workspaceId), remark: 'rule-' + n }),
    id: 'rule-' + n, ingress_group_id: 'group', pinned_ingress_node_id: 'node', listen_port_start: port,
    listen_port_end: port, lifecycle_state: 'active', traffic_used_bytes: 0,
  };
}
const page = (number: number, total: number, items: RouteResponse[] = []): PageResponse<RouteResponse> =>
  ({ items, total, page: number, per_page: 200 });
const first = (total = 201) => page(1, total, Array.from({ length: Math.min(200, total) }, (_, i) => row(i + 1)));
const reply = (data: PageResponse<RouteResponse>) => ({ data: { data }, response: new Response() });
const settle = () => new Promise<void>((resolve) => { setImmediate(resolve); });
function deferred<T>() {
  let resolve!: (result: T) => void;
  let reject!: (error: Error) => void;
  const pending = new Promise<T>((ok, fail) => { resolve = ok; reject = fail; });
  return { pending, resolve, reject };
}
type Props = Controls[number]['props'];
function session(who: MeResponse) { client.setQueryData(ME_QUERY_KEY, who); }
const render = (...steps: Step[]) => renderPortal(client, i18n, cleanups, ...steps);
function observe(queryKey: QueryKey, enabled = true) {
  const queryFn = client.getQueryCache().find({ queryKey, exact: true })?.options.queryFn;
  if (typeof queryFn !== 'function') throw new Error('The portal did not register the read');
  const source = new QueryObserver(client, { queryKey, queryFn, enabled, retry: false, staleTime: Infinity });
  const stop = source.subscribe(() => {});
  cleanups.push(stop);
  return { source, stop };
}
function emit(event: PanelStreamEvent) { listeners.forEach((listener) => listener(event)); }
const summary = (page: number, pages: number, total: number) =>
  i18n.t('portal.pagination.summary', { ns: 'routes', page, pages, total });
function clipboard() {
  const write = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
  vi.stubGlobal('navigator', { clipboard: { writeText: write } });
  return write;
}
beforeEach(async () => {
  if (!i18n.isInitialized) {
    await i18n.init({ lng: 'en', resources: { en: { routes: enRoutes, billing: enBilling, status: enStatus } } });
  }
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  session(member);
  noFetch.mockClear();
  vi.stubGlobal('fetch', noFetch);
  get.mockReset().mockRejectedValue(new Error('Unexpected GET'));
});
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
  client.clear();
  expect(listeners.size).toBe(0);
  expect(noFetch).not.toHaveBeenCalled();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
describe('My Rules server pages', () => {
  it.each([[0, 1], [200, 1], [201, 2], [400, 2], [401, 3]])('reports %i rules across %i pages without automatic page reads', (total, pages) => {
    client.setQueryData(key(1), first(total));
    const { html, nodes } = render();
    expect(html).toContain(summary(1, pages, total));
    expect(html.includes(enRoutes.portal.askAdmin)).toBe(total === 0);
    expect(button(nodes, pg.previous).disabled).toBe(true);
    expect(button(nodes, pg.next).disabled).toBe(pages === 1);
    expect(button(nodes, !total ? enRoutes.actions.copyAllAddresses : pages === 1 ? enRoutes.portal.copyPorts : pg.copyPorts).disabled).toBe(total === 0);
    expect(button(nodes, pages === 1 ? enRoutes.portal.exportPorts : pg.exportPage).disabled).toBe(total === 0);
    expect(client.getQueryCache().findAll({ queryKey: ['portal-routes'] }).map(({ queryKey }) => queryKey)).toEqual([key(1)]);
    expect(get).not.toHaveBeenCalled();
  });

  it('reads the 201st rule on Next and limits clipboard and five-column TXT output to that page', async () => {
    session({ ...member, role: 'super_admin' });
    client.setQueryData(key(1), first());
    client.setQueryData(['node-groups'], { items: [{ id: 'group', public_addrs: [groupHost] }] });
    client.setQueryData(['nodes'], { items: [{ id: 'node', public_addrs: [nodeHost] }] });
    get.mockResolvedValueOnce(reply(page(2, 201, [row(201)])));
    let read: Promise<unknown> | undefined;
    const pending = render(
      () => { expect(client.getQueryState(key(2))).toBeUndefined(); },
      click(pg.next),
      (nodes) => {
        expect(button(nodes, pg.copyPage).disabled).toBe(true);
        expect(button(nodes, pg.exportPage).disabled).toBe(true);
        read = observe(key(2), false).source.refetch();
      },
    );
    expect(pending.html).not.toContain('rule-200');
    expect(pending.html).toContain('Loading rules on page 2');
    await read;
    expect(get.mock.calls).toEqual([request(2)]);

    const write = clipboard();
    const link = { href: '', download: '', click: vi.fn() };
    const url = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:fixture');
    const revoke = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
    vi.stubGlobal('document', { createElement: vi.fn().mockReturnValue(link) });
    const { html, nodes } = render(click(pg.next), click(pg.copyPage), click(pg.exportPage));
    expect(html).toContain(summary(2, 2, 201));
    expect(html).toContain('rule-201');
    expect(html).not.toMatch(/rule-200|rule-199/);
    expect(button(nodes, pg.next).disabled).toBe(true);
    expect(write.mock.calls).toEqual([[groupHost + ':10201']]);
    expect(link).toMatchObject({ href: 'blob:fixture', download: 'relvo-ports.txt' });
    expect(link.click).toHaveBeenCalledTimes(1);
    expect(revoke.mock.calls).toEqual([['blob:fixture']]);
    expect(await (url.mock.calls[0][0] as Blob).text()).toBe('rule-201\t' + groupHost + ':10201\t10201\ttcp\tactive');
    expect(get.mock.calls).toEqual([request(2)]);
  });

  it('never exposes cached operator inventory to a member, including clipboard, export and wizard', async () => {
    client.setQueryData(key(1), first(1));
    client.setQueryData(['node-groups'], { items: [{ id: 'group', public_addrs: [groupHost] }] });
    client.setQueryData(['nodes'], { items: [{ id: 'node', public_addrs: [nodeHost] }] });
    client.setQueryData(['group-members', 'group'], [{ group_id: 'group', node_id: 'node' }]);
    const write = clipboard();
    const url = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:fixture');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
    vi.stubGlobal('document', { createElement: vi.fn().mockReturnValue({ click: vi.fn() }) });
    const { html, nodes } = render(click(enRoutes.portal.copyPorts), click(enRoutes.portal.exportPorts),
      click(enRoutes.actions.create));
    expect(html).not.toContain(nodeHost);
    expect(html).not.toContain(groupHost);
    expect(html).toContain(enRoutes.portal.noAddress);
    expect(write.mock.calls).toEqual([['10001']]);
    expect(await (url.mock.calls[0][0] as Blob).text()).toBe('rule-1\t:10001\t10001\ttcp\tactive');
    expect(nodes.find(node => node.type === RouteWizard)?.props).toMatchObject({
      groups: [], nodes: [], groupMembers: [], showGroupAddress: false, retryGroups: undefined,
    });
  });

  it('offers only active workspace rules permitted by the earliest live grant', () => {
    const group = '13333333-1111-4111-8111-111111111111';
    const allowed = { ...row(1), ingress_group_id: group, pinned_ingress_node_id: undefined };
    client.setQueryData(key(1), page(1, 4, [allowed,
      { ...allowed, id: 'foreign', workspace_id: 'another' },
      { ...allowed, id: 'disabled', lifecycle_state: 'suspended' },
      { ...allowed, id: 'disallowed', ingress_group_id: '22222222-2222-4222-8222-222222222222' },
    ]));
    const grant = { id: 'a', workspace_id: workspace, read_only: false, policy_id: 'live', total_bytes: 100, used_bytes: 0 };
    client.setQueryData(grantsKey, { page: 1, per_page: 20, total: 3, items: [
      { ...grant, id: 'b', policy_id: 'unlimited' }, { ...grant, expires_at: '2099-01-01T00:00:00Z' },
      { ...grant, id: 'c', policy_id: 'expired', expires_at: '2001-01-01T00:00:00Z' },
    ] });
    client.setQueryData(['quota-policies', 'portal', workspace, member.user_id, 1, 20], {
      page: 1, per_page: 20, total: 1, items: [{ id: 'live', name: 'Starter', allow_direct: true, allow_udp: false,
        allowed_ingress_group_ids: [group], allowed_egress_group_ids: [] }],
    });
    const { nodes } = render(click(enRoutes.actions.create));
    expect(nodes.find(node => node.type === RouteWizard)?.props).toMatchObject({
      memberIngress: { routes: [allowed], allowUdp: false },
    });
  });

  it('starts the ingress picker on page one even if the visible rules are on a later page', () => {
    const firstAllowed = { ...row(1), ingress_group_id: '13333333-1111-4111-8111-111111111111', pinned_ingress_node_id: undefined };
    const last = { ...firstAllowed, id: 'rule-201', remark: 'rule-201' };
    client.setQueryData(key(1), page(1, 201, [firstAllowed]));
    client.setQueryData(key(2), page(2, 201, [last]));
    client.setQueryData(grantsKey, { page: 1, per_page: 20, total: 0, items: [] });
    const { nodes } = render(click(pg.next), click(enRoutes.actions.create));
    expect(nodes.find(node => node.type === RouteWizard)?.props).toMatchObject({
      memberIngress: { routes: [firstAllowed], pager: { page: 1, pages: 2 } },
    });
  });

  it('copies and downloads only visible workspace rows even when the count suggests a single page', async () => {
    session({ ...member, role: 'super_admin' });
    const pinned = { ...row(1), ingress_group_id: undefined };
    client.setQueryData(key(1), page(1, 2, [pinned, row(2, 'foreign-workspace')]));
    client.setQueryData(['nodes'], { items: [{ id: 'node', public_addrs: [nodeHost] }] });
    const write = clipboard();
    const url = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:fixture');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
    vi.stubGlobal('document', { createElement: vi.fn().mockReturnValue({ click: vi.fn() }) });
    const { html } = render(click(pg.copyPage), click(pg.exportPage));
    expect(html).not.toMatch(/rule-2|Copy All Addresses/);
    expect(write.mock.calls).toEqual([['[' + nodeHost + ']:10001']]);
    expect(await (url.mock.calls[0][0] as Blob).text()).toBe('rule-1\t[' + nodeHost + ']:10001\t10001\ttcp\tactive');
  });

  it.each([[2, 50], [2, 201], [3, 50]])('recovers from empty page %i after the count changes to %i', (tail, total) => {
    const originalTotal = tail === 3 ? 401 : 201;
    const steps = Array.from({ length: tail - 1 }, () => click(pg.next));
    client.setQueryData(key(1), first(originalTotal));
    if (tail === 3) client.setQueryData(key(2), page(2, 401, Array.from({ length: 200 }, (_, i) => row(i + 201))));
    client.setQueryData(key(tail), page(tail, total));
    const view = render(...steps);
    expect(view.html).toContain(i18n.t('portal.pagination.unavailable', {
      ns: 'routes', page: tail, pages: Math.ceil(total / 200), total,
    }));
    expect(view.html).not.toContain(enRoutes.portal.empty);
    expect(button(view.nodes, pg.copyPage).disabled).toBe(true);
    expect(button(view.nodes, pg.exportPage).disabled).toBe(true);
    expect(button(view.nodes, pg.next).disabled).toBe(true);
    expect(get).not.toHaveBeenCalled();
    const restored = render(...steps, click(pg.backToPage.replace('{{page}}', '1')));
    expect(restored.html).toContain(summary(1, tail, originalTotal));
    expect(get).not.toHaveBeenCalled();
  });

  it('hides retained rows after a failed refresh and retries the same page manually', async () => {
    client.setQueryData(key(1), first());
    client.setQueryData(key(2), page(2, 201, [row(201)]));
    const error = new ApiClientError({ code: 'INTERNAL_ERROR', status: 500, message: 'raw fixture' });
    await expect(client.fetchQuery({ queryKey: key(2), staleTime: 0, queryFn: async () => { throw error; } })).rejects.toBe(error);
    // Represent the already-settled error, not SSR's optimistic remount.
    client.setQueryDefaults(key(2), { refetchOnMount: false });
    const optimistic = QueryObserver.prototype.getOptimisticResult;
    let commitPage: () => void = () => { throw new Error('Missing page 2 observer'); };
    vi.spyOn(QueryObserver.prototype, 'getOptimisticResult').mockImplementation(function (this: QueryObserver, options) {
      // React Query applies setOptions in a passive effect, absent in SSR.
      if (options.queryKey[0] === 'portal-routes' && options.queryKey[3] === 2) commitPage = () => this.setOptions(options);
      return optimistic.call(this, options);
    });
    get.mockResolvedValueOnce(reply(page(2, 201, [row(201)])));
    const view = render(click(pg.next));
    expect(view.html).toContain(enRoutes.errors.INTERNAL_ERROR);
    expect(view.html).not.toContain(enRoutes.portal.empty);
    expect(view.html).not.toMatch(/raw fixture|rule-201/);
    expect(button(view.nodes, pg.copyPage).disabled).toBe(true);
    expect(get).not.toHaveBeenCalled();
    render(click(pg.next), (nodes) => { commitPage(); click(pg.retry)(nodes); });
    await settle();
    expect(get.mock.calls).toEqual([request(2)]);
    expect(render(click(pg.next)).html).toContain('rule-201');
  });

  it.each(['navigated', 'fresh hint', 'returned'] as const)('keeps grant and page hint lifetimes separate (%s)', async (scenario) => {
    vi.useFakeTimers();
    const tail = page(2, 201, [row(201)]);
    const grantPage = { ...page(1, 0), per_page: 20 };
    client.setQueryData(key(1), first());
    client.setQueryData(grantsKey, grantPage);
    get.mockImplementation(async (url) => reply(url === '/api/v1/routes' ? tail : grantPage));
    const hint = (routeId: string, lastEventId: string) =>
      ({ type: 'route.changed', data: { workspace_id: workspace, route_id: routeId }, lastEventId });
    render(
      (nodes) => {
        observe(key(1));
        observe(grantsKey);
        emit(hint(row(1).id, '1'));
        emit({ type: 'quota.grant_changed', data: { workspace_id: workspace, grant_id: 'fixture-grant' }, lastEventId: '2' });
        click(pg.next)(nodes);
      },
      (nodes) => {
        // Let the real portal build the page query before seeding it.
        client.setQueryData(key(2), tail);
        observe(key(2));
        expect(listeners.size).toBe(1);
        if (scenario === 'returned') click(pg.previous)(nodes);
        if (scenario === 'fresh hint') {
          emit(hint(row(201).id, '3'));
          emit(hint(row(201).id, '4'));
        }
      },
    );
    await vi.advanceTimersByTimeAsync(99);
    expect(get).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    const grantRequest = ['/api/v1/quota-grants', { params: { query: { workspace_id: workspace, page: 1, per_page: 20 } }, signal: expect.any(AbortSignal) }];
    expect(get.mock.calls).toEqual(scenario === 'fresh hint' ? [request(2), grantRequest] : [grantRequest]);
    expect(client.getQueryState(key(1))?.isInvalidated).toBe(false);
    if (scenario !== 'fresh hint') expect(client.getQueryState(key(2))?.isInvalidated).toBe(false);
  });

  it('does not let a canceled first-page read replace the visible second page', async () => {
    client.setQueryData(key(1), first());
    const old = deferred<ReturnType<typeof reply>>();
    get.mockReturnValueOnce(old.pending).mockResolvedValueOnce(reply(page(2, 201, [row(201)])));
    let read: Promise<unknown> | undefined;
    render(
      (nodes) => {
        const { source, stop } = observe(key(1));
        void source.refetch();
        click(pg.next)(nodes);
        stop();
      },
      () => { read = observe(key(2), false).source.refetch(); },
    );
    await read;
    old.resolve(reply(page(1, 1, [row(777)])));
    await settle();
    expect(get.mock.calls).toEqual([request(1), request(2)]);
    expect(client.getQueryData(key(1))).toEqual(first());
    const { html } = render(click(pg.next));
    expect(html).toContain('rule-201');
    expect(html).not.toContain('rule-777');
  });

  it('resets page and sync disclosure across account and workspace switches, and retires clipboard fallback', async () => {
    const otherMember = { ...member, user_id: 'other-user' };
    const otherWorkspace = { ...member, tenant_id: 'other-workspace' };
    client.setQueryData(key(1), first());
    client.setQueryData(key(2), page(2, 201, [row(201)]));
    client.setQueryData(key(1, otherMember), page(1, 1, [row(450)]));
    client.setQueryData(key(1, otherWorkspace), page(1, 1, [row(451, otherWorkspace.tenant_id)]));
    const pending = deferred<void>();
    const write = clipboard().mockReturnValueOnce(pending.pending);
    const fallback = vi.fn();
    vi.stubGlobal('document', { createElement: fallback });
    const history = deferred<unknown>();
    get.mockReturnValueOnce(history.pending);
    const { html } = render(
      click(pg.next),
      (nodes) => {
        nodes.find((node) => node.props['aria-expanded'] === false)?.props.onClick?.();
        click(pg.copyPorts)(nodes);
      },
      (nodes) => { expect(nodes.some((node) => node.props['aria-expanded'] === true)).toBe(true); session(otherMember); },
      (nodes) => {
        expect(button(nodes, pg.previous).disabled).toBe(true);
        expect(nodes.some((node) => node.props.children === 'rule-450')).toBe(true);
        expect(nodes.some((node) => node.props['aria-expanded'] === true)).toBe(false);
        session(otherWorkspace);
      },
      (nodes) => {
        expect(button(nodes, pg.previous).disabled).toBe(true);
        expect(nodes.some((node) => node.props.children === 'rule-451')).toBe(true);
        session(member);
      },
      (nodes) => { expect(button(nodes, pg.previous).disabled).toBe(true); },
    );
    history.resolve({ data: { data: [] }, response: new Response() });
    pending.reject(new Error('synthetic late rejection'));
    await settle();
    expect(get.mock.calls).toEqual([['/api/v1/routes/rule-201/status', undefined]]);
    expect(write.mock.calls).toEqual([['10201']]);
    expect(fallback).not.toHaveBeenCalled();
    expect(html).toContain(summary(1, 2, 201));
    expect(html).not.toMatch(/rule-201|rule-450|rule-451|aria-expanded="true"/);
  });

  it('scopes a synthetic save to the current exact reads and discards a retired callback', () => {
    client.setQueryData(key(1), first());
    client.setQueryData(key(2), page(2, 201, [row(201)]));
    const invalidate = vi.spyOn(client, 'invalidateQueries');
    let saved: Props['onSaved'];
    render(click(enRoutes.actions.create),
      (nodes) => {
        saved = nodes.find((node) => node.type === RouteWizard)?.props.onSaved;
        expect(saved).toBeTypeOf('function');
        click(pg.next)(nodes);
      },
      () => { saved?.(row(601)); },
      () => { session({ ...member, user_id: 'different' }); },
      () => { saved?.(row(602)); },
    );
    expect(invalidate.mock.calls).toEqual([
      [{ queryKey: key(2), exact: true, type: 'active' }],
      [{ queryKey: grantsKey, exact: true, type: 'active' }],
    ]);
    expect(get).not.toHaveBeenCalled();
  });
});

describe('workspace exports', () => {
  it('does not copy or download a late response after the member changes', async () => {
    client.setQueryData(key(1), first(201));
    const write = clipboard();
    const url = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:discard');
    const csv = deferred<Response>();
    const api = vi.fn(() => csv.pending);
    vi.stubGlobal('fetch', api);
    const read = deferred<unknown>();
    get.mockReturnValueOnce(read.pending);
    render(click(pg.copyWorkspace));
    expect(get).toHaveBeenCalledWith('/api/v1/routes/export-port-table',
      expect.objectContaining({ params: { query: { fmt: 'json', workspace_id: workspace } } }));
    session({ ...member, user_id: 'different' });
    read.resolve({ data: { data: { rows: [{ host: groupHost, port_start: 10000, port_end: 10000 }], total: 1 } }, response: new Response() });
    await settle();
    expect(write).not.toHaveBeenCalled();
    session(member);
    render(click(pg.exportWorkspace));
    expect(api).toHaveBeenCalledTimes(1);
    session({ ...member, tenant_id: 'another' });
    csv.resolve(new Response('host,port_start\nexample.invalid,20001\n', { headers: { 'Content-Type': 'text/csv' } }));
    await settle();
    expect(url).not.toHaveBeenCalled();
  });
});
