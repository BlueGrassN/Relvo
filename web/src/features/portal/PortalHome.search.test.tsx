import { QueryClient, QueryClientProvider, QueryObserver, type QueryKey } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { Children, isValidElement, useLayoutEffect, useState, type EffectCallback, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import enBilling from '../../locales/en/billing.json';
import enRoutes from '../../locales/en/routes.json';
import enStatus from '../../locales/en/status.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, type SessionContextValue } from '../auth/useSession';
import { routesPlugin } from '../routes';
import { buildCreatePayload, emptyRouteForm } from '../routes/routeForm';
import type { PageResponse, RouteResponse } from '../routes/routesApi';
import { portalReadKeys } from './portalEvents';

const get = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>());
const subscribe = () => () => {};

vi.mock('react', async (load) => ({ ...await load<typeof import('react')>(), useLayoutEffect: vi.fn() }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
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
const member: MeResponse = {
  user_id: 'fixture-user', tenant_id: workspace, role: 'user', auth_method: 'session', scopes: [],
};
const pg = enRoutes.portal.pagination;
const search = enRoutes.portal.search;
const queryKey = (page: number, q = '', me = member) => {
  const base = ['portal-routes', me.tenant_id, me.user_id, page, 200] as const;
  return q ? [...base, { q }] as const : base;
};
const request = (page: number, q = '') => [
  '/api/v1/routes', { params: { query: { workspace_id: workspace, page, per_page: 200, ...(q ? { q } : {}) } } },
];
const i18n = createInstance();
const noFetch = vi.fn(() => { throw new Error('Unexpected network access'); });
const cleanups: (() => void)[] = [];
let client: QueryClient;

function currentSession(): SessionContextValue {
  const me = client.getQueryData<MeResponse>(ME_QUERY_KEY) ?? null;
  return {
    me, status: me ? 'authenticated' : 'unauthenticated', error: null, sessionExpired: false,
    hasHadSession: true, capabilities: [], login: vi.fn(), logout: vi.fn(),
  };
}
function session(me: MeResponse) { client.setQueryData(ME_QUERY_KEY, me); }
function rule(id: string, port = 18001, owner = workspace): RouteResponse {
  return {
    ...buildCreatePayload({ ...emptyRouteForm(owner), remark: id }),
    id, ingress_group_id: 'fixture-group', listen_port_start: port, listen_port_end: port,
    lifecycle_state: 'active', traffic_used_bytes: 0,
  };
}
function result(page: number, total: number, ...items: RouteResponse[]): PageResponse<RouteResponse> {
  return { page, per_page: 200, total, items };
}
const reply = (data: PageResponse<RouteResponse>) => ({ data: { data }, response: new Response() });

type Props = {
  children?: ReactNode;
  value?: string;
  disabled?: boolean;
  onClick?: () => void;
  onChange?: (event: { currentTarget: { value: string } }) => void;
  onSubmit?: (event: { preventDefault: () => void }) => void;
};
type Controls = ReactElement<Props>[];
type Step = (nodes: Controls) => void;
function controls(tree: ReactNode): Controls {
  return Children.toArray(tree).flatMap((node) => isValidElement<Props>(node) ? [node, ...controls(node.props.children)] : []);
}
function find(nodes: Controls, type: string, label?: string): Props {
  const node = nodes.find((node) => node.type === type && (label === undefined || node.props.children === label));
  if (!node) throw new Error('Missing ' + type + ': ' + label);
  return node.props;
}
const typeText = (value: string): Step => (nodes) => {
  const { onChange } = find(nodes, 'input');
  if (!onChange) throw new Error('Missing search input handler');
  onChange({ currentTarget: { value } });
};
const submit: Step = (nodes) => {
  const { onSubmit } = find(nodes, 'form');
  if (!onSubmit) throw new Error('Missing search form handler');
  const preventDefault = vi.fn();
  onSubmit({ preventDefault });
  expect(preventDefault).toHaveBeenCalledOnce();
};
const click = (label: string): Step => (nodes) => {
  const { disabled, onClick } = find(nodes, 'button', label);
  if (disabled || !onClick) throw new Error('Unavailable button: ' + label);
  onClick();
};

// Use the registered /portal entry and its real layout callbacks. The
// repository's Node SSR renderer has no DOM or passive effect phase.
function render(...steps: Step[]) {
  const element = routesPlugin.routes?.find(({ path }) => path === '/portal')?.element;
  if (!isValidElement(element) || typeof element.type !== 'function') throw new Error('Missing /portal');
  const Portal = element.type as () => ReactElement;
  const effects = vi.mocked(useLayoutEffect);
  let layouts: { deps: readonly unknown[] | undefined; cleanup: ReturnType<EffectCallback> }[] = [];
  function Capture() {
    const [index, advance] = useState(0);
    effects.mockClear();
    const view = Portal();
    const next = [...effects.mock.calls];
    const keep = next.map(([, deps], i) => {
      const old = layouts[i];
      return deps && old?.deps?.length === deps.length && deps.every((dep, n) => Object.is(dep, old.deps?.[n]))
        ? old : undefined;
    });
    layouts.forEach(({ cleanup }, i) => { if (!keep[i] && typeof cleanup === 'function') cleanup(); });
    layouts = next.map(([effect, deps], i) => keep[i] ?? { deps, cleanup: effect() });
    if (index < steps.length) {
      steps[index](controls(view));
      advance(index + 1);
    }
    return view;
  }
  cleanups.push(() => layouts.forEach(({ cleanup }) => { if (typeof cleanup === 'function') cleanup(); }));
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}><QueryClientProvider client={client}><Capture /></QueryClientProvider></I18nextProvider>,
  );
}
function readRegistered(key: QueryKey) {
  const queryFn = client.getQueryCache().find({ queryKey: key, exact: true })?.options.queryFn;
  if (typeof queryFn !== 'function') throw new Error('Missing portal query for ' + JSON.stringify(key));
  const observer = new QueryObserver(client, { queryKey: key, queryFn, enabled: false, retry: false, staleTime: Infinity });
  cleanups.push(observer.subscribe(() => {}));
  return observer.refetch();
}

beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({
    lng: 'en', resources: { en: { routes: enRoutes, billing: enBilling, status: enStatus } },
  });
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  session(member);
  vi.stubGlobal('fetch', noFetch);
  noFetch.mockClear();
  get.mockReset().mockRejectedValue(new Error('Unexpected GET'));
});
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
  client.clear();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  expect(noFetch).not.toHaveBeenCalled();
});

describe('My Rules server search', () => {
  it('keeps the member list visible without offering creation when the workspace is read-only', () => {
    client.setQueryData(queryKey(1), result(1, 1, rule('rule-1')));
    const html = render();
    expect(html).toContain('rule-1');
    expect(html).not.toContain(enRoutes.actions.create);
  });

  it('explains who can assign the first rule only after a successful empty unfiltered read', () => {
    expect(render()).not.toContain(enRoutes.portal.askAdmin);
    client.setQueryData(queryKey(1), result(1, 0));
    expect(render()).toContain(enRoutes.portal.askAdmin);
    client.setQueryData(queryKey(1, 'unmatched'), result(1, 0));
    const filtered = render(typeText('unmatched'), submit);
    expect(filtered).toContain(search.empty);
    expect(filtered).not.toContain(enRoutes.portal.askAdmin);
  });

  it('keeps unfiltered keys and separates filtered keys by workspace, user, page, and q', () => {
    const key = portalReadKeys.routes;
    expect(key(workspace, member.user_id, 1)).toEqual(queryKey(1));
    expect(key(workspace, member.user_id, 1, '')).toEqual(queryKey(1));
    const filtered = key(workspace, member.user_id, 1, 'match');
    expect(filtered).toEqual(queryKey(1, 'match'));
    expect([
      key(workspace, member.user_id, 1), key('other-workspace', member.user_id, 1, 'match'),
      key(workspace, 'other-user', 1, 'match'), key(workspace, member.user_id, 2, 'match'),
      key(workspace, member.user_id, 1, 'other'),
    ]).not.toContainEqual(filtered);
  });

  it('applies only a submitted query, starts at page 1, pages with q, and clears back to the original read', async () => {
    const term = '北角+&?';
    const initial = result(1, 201, rule('all-first'));
    client.setQueryData(queryKey(1), initial);
    client.setQueryData(queryKey(2), result(2, 201, rule('all-tail')));
    get.mockResolvedValueOnce(reply(result(1, 201, rule('match-first'))))
      .mockResolvedValueOnce(reply(result(2, 201, rule('match-tail'))))
      .mockResolvedValueOnce(reply(initial));
    let read: Promise<unknown> | undefined;
    const pending = render(click(pg.next), typeText(' ' + term + ' '), (nodes) => {
      expect(find(nodes, 'input').value).toBe(' ' + term + ' ');
      expect(client.getQueryCache().findAll({ queryKey: ['portal-routes'] }).map(({ queryKey }) => queryKey))
        .toEqual([queryKey(1), queryKey(2)]);
      expect(get).not.toHaveBeenCalled();
    }, submit, (nodes) => {
      expect(find(nodes, 'input').value).toBe(term);
      expect(find(nodes, 'button', pg.previous).disabled).toBe(true);
      expect(find(nodes, 'button', pg.copyPage).disabled).toBe(true);
      read = readRegistered(queryKey(1, term));
    });
    expect(pending).toContain('Loading matching rules on page 1');
    expect(pending).not.toMatch(/all-first|all-tail/);
    await read;
    expect(get.mock.calls).toEqual([request(1, term)]);

    const paging = render(typeText(term), submit, submit, typeText('not applied'), click(pg.next), () => {
      expect(client.getQueryState(queryKey(1, 'not applied'))).toBeUndefined();
      read = readRegistered(queryKey(2, term));
    });
    expect(paging).toContain('Loading matching rules on page 2');
    expect(paging).not.toContain('match-first');
    await read;
    const current = render(typeText(term), submit, click(pg.next));
    expect(current).toContain('Page 2 of 2 · 201 matching rules');
    expect(current).toContain('match-tail');
    expect(current).not.toMatch(/match-first|all-tail/);
    expect(get.mock.calls).toEqual([request(1, term), request(2, term)]);

    const cleared = render(typeText(term), submit, click(pg.next), click(search.clear), (nodes) => {
      expect(find(nodes, 'input').value).toBe('');
      expect(find(nodes, 'button', pg.previous).disabled).toBe(true);
      read = readRegistered(queryKey(1));
    });
    await read;
    expect(get.mock.calls).toEqual([request(1, term), request(2, term), request(1)]);
    expect(cleared).toContain('all-first');
    expect(cleared).not.toMatch(/match-tail|matching rules on page/);
  });
});
