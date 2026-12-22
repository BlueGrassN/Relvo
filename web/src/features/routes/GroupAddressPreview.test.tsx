import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { Children, isValidElement, useState, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError } from '../../api/client';
import enBilling from '../../locales/en/billing.json';
import en from '../../locales/en/routes.json';
import zhBilling from '../../locales/zh/billing.json';
import zh from '../../locales/zh/routes.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, SessionProvider, type SessionContextValue } from '../auth/useSession';
import { PortalHome } from '../portal/PortalHome';
import { BatchBar, type BatchBarProps } from './BatchBar';
import { RouteWizard, useRouteGroups, type RouteWizardProps } from './RouteWizard';
import { RoutesPage } from './RoutesPage';
import { createRoute, listGroups, updateRoute, type NodeGroupResponse, type PageResponse } from './routesApi';

const blockedApi = vi.hoisted(() => vi.fn(() => { throw new Error('Unexpected HTTP call in SSR'); }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: blockedApi, POST: blockedApi, PUT: blockedApi, PATCH: blockedApi, DELETE: blockedApi },
}));
vi.mock('./routesApi', async (load) => ({
  ...await load<typeof import('./routesApi')>(),
  listGroups: vi.fn(), createRoute: vi.fn(), updateRoute: vi.fn(),
}));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '', apiBasePath: '/api/v1' }) }));
vi.mock('@/features/auth/useSession', () => vi.importActual('../auth/useSession'));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe: () => () => {} }) }));
vi.mock('@/app/shellContext', () => ({ useShellContext: () => ({ registerPaletteCommand: () => () => {} }) }));
vi.mock('@/app/plugins', () => ({
  useRouteWizardSlots: () => [], useRouteTransports: () => [], useRoutePathOptions: () => ({}), useRouteTargetEditor: () => undefined,
}));
vi.mock('@/components/shared/HopChainBadge', () => ({ HopChainBadge: () => null }));
vi.mock('@/components/shared/DataTable', () => ({ DataTable: () => null }));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));

const workspaceId = '11111111-1111-4111-8111-111111111111';
const otherWorkspace = '55555555-5555-4555-8555-555555555555';
const first = 'z-first.example.invalid';
const second = 'a-second.example.invalid';
const hybridHost = 'hybrid.example.invalid';
const nodeHost = 'node-only.example.invalid';
const group: NodeGroupResponse = {
  id: '22222222-2222-4222-8222-222222222222', name: 'Sample ingress', role: 'ingress',
  public_addrs: [' ' + first + ' ', second, first], billing_direction: 'both',
  multiplier_mode: 'ingress_only', multiplier_bps: 12500, overhead_factor_bps: 11000, allow_private_targets: false,
};
const hybrid: NodeGroupResponse = {
  ...group, id: '33333333-3333-4333-8333-333333333333', name: 'Sample hybrid',
  role: 'hybrid', public_addrs: [hybridHost],
};
const egress: NodeGroupResponse = {
  ...group, id: '44444444-4444-4444-8444-444444444444', name: 'Sample egress',
  role: 'egress', public_addrs: ['egress.example.invalid'],
};
const groupKey = ['node-groups'] as const;
const groupPage: PageResponse<NodeGroupResponse> = { items: [group, hybrid, egress], page: 1, per_page: 200, total: 3 };
const member: MeResponse = { user_id: 'sample-user', tenant_id: workspaceId, role: 'user', auth_method: 'session', scopes: [] };
const session: SessionContextValue = {
  status: 'authenticated', me: member, error: null, sessionExpired: false, hasHadSession: true,
  capabilities: [], login: vi.fn(), logout: vi.fn(),
};
const resources = { en: { routes: en, billing: enBilling }, zh: { routes: zh, billing: zhBilling } };
const i18n = createInstance();
let client: QueryClient;

beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({ lng: 'en', resources });
  await i18n.changeLanguage('en');
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity, gcTime: Infinity } } });
  vi.mocked(listGroups).mockReset().mockResolvedValue(groupPage);
  blockedApi.mockClear();
});
afterEach(() => {
  client.clear();
  expect(blockedApi).not.toHaveBeenCalled();
  expect(createRoute).not.toHaveBeenCalled();
  expect(updateRoute).not.toHaveBeenCalled();
});

function render(view: ReactNode) {
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}><QueryClientProvider client={client}>{view}</QueryClientProvider></I18nextProvider>,
  );
}

type ControlProps = Pick<BatchBarProps, 'groupsQueryFn'> & Pick<Partial<RouteWizardProps>, 'groups' | 'showGroupAddress'> & {
  id?: string;
  children?: ReactNode;
  disabled?: boolean;
  onChange?: (event: { target: { value: string } }) => void;
  onClick?: () => void;
};
type Control = ReactElement<ControlProps>;
type Action = (nodes: Control[]) => void;

function controls(tree: ReactNode): Control[] {
  return Children.toArray(tree).flatMap((node) =>
    isValidElement<ControlProps>(node) ? [node, ...controls(node.props.children)] : []);
}
function change(id: string, value: string): Action {
  return (nodes) => {
    const field = nodes.find((node) => node.props.id === id && node.props.onChange);
    if (!field?.props.onChange || field.props.disabled) throw new Error('No editable field: ' + id);
    field.props.onChange({ target: { value } });
  };
}
function click(label: string): Action {
  return (nodes) => {
    const button = nodes.find((node) => node.type === 'button' && node.props.children === label);
    if (!button?.props.onClick || button.props.disabled) throw new Error('No enabled button: ' + label);
    button.props.onClick();
  };
}
const select = (value: string) => change('wiz-ingress', value);

function wizard(overrides: Partial<RouteWizardProps>, ...actions: Action[]) {
  const props: RouteWizardProps = {
    variant: 'admin', groups: groupPage.items, workspaceId,
    nodes: [{ id: '66666666-6666-4666-8666-666666666666', name: 'Sample node', status: 'online',
      billing_timezone: 'UTC', public_addrs: [nodeHost] }],
    onClose: vi.fn(), onSaved: vi.fn(), ...overrides,
  };
  function Driver() {
    const [index, advance] = useState(0);
    const view = RouteWizard(props);
    if (index < actions.length) {
      actions[index](controls(view));
      advance(index + 1);
    }
    return view;
  }
  return render(<Driver />);
}
const preview = (html: string) => /<p id="wiz-ingress-geodns"[^>]*>([^<]*)<\/p>/.exec(html)?.[1];
const hint = (html: string) => /<p id="wiz-ingress-hint"[^>]*>([^<]*)<\/p>/.exec(html)?.[1];

describe('wizard group GeoDNS', () => {
  it.each([['admin', 'en'], ['portal', 'zh']] as const)('shows only the selected group next to the destination (%s, %s)', async (variant, locale) => {
    await i18n.changeLanguage(locale);
    const { routes } = resources[locale];
    const props = { variant, showGroupAddress: true };
    expect(preview(wizard(props))).toBeUndefined();

    const shown = wizard(props, select(group.id));
    const text = routes.fields.groupGeoDns.replace('{{addresses}}', [first, second].join(', '));
    expect(hint(shown)).toContain(routes.fields.groupMultiplier);
    expect(hint(shown)).toContain(routes.fields.groupOverhead);
    expect(preview(shown)).toBe(text);
    expect(shown.indexOf('id="wiz-ingress-geodns"')).toBeGreaterThan(shown.indexOf('id="wiz-ingress-hint"'));
    expect(shown).toContain('aria-describedby="wiz-ingress-geodns"');
    expect(shown).not.toContain(hybridHost);
    expect(shown).not.toContain(nodeHost);

    expect(preview(wizard(props, select(group.id), select(hybrid.id)))).toContain(hybridHost);
    expect(preview(wizard(props, select(group.id), select(egress.id)))).toBeUndefined();
    expect(preview(wizard(props, select(group.id), select('')))).toBeUndefined();
    const named = wizard(props, select(group.id), change('wiz-remark', 'Example'));
    expect(named).toContain('id="target-0-host"');
    expect(preview(named)).toBe(text);
  });

  it.each([
    { value: undefined }, { value: null }, { value: [] }, { value: first },
    { value: { addresses: [first] } }, { value: [[first]] }, { value: [first, [second]] },
    { value: [first, 3] }, { value: [first, null] }, { value: [first, '   '] }, { value: Array(1) },
  ])('rejects the whole absent or malformed group field ($value)', ({ value }) => {
    const html = wizard({ groups: [{ ...group, public_addrs: value }], showGroupAddress: true },
      select(group.id), change('wiz-pinned', '66666666-6666-4666-8666-666666666666'));
    expect(hint(html)).toContain(en.fields.groupOverhead);
    expect(preview(html)).toBeUndefined();
    expect(html).not.toContain(first);
    expect(html).not.toContain(nodeHost);
  });

  it('does not opt in by default or show data against a different explicit workspace', () => {
    const hidden = wizard({}, select(group.id));
    expect(hint(hidden)).toBeDefined();
    expect(preview(hidden)).toBeUndefined();
    const props = { showGroupAddress: true };
    const changed = [select(group.id), change('wiz-workspace', otherWorkspace)];
    expect(preview(wizard(props, ...changed))).toBeUndefined();
    expect(preview(wizard(props, ...changed, change('wiz-workspace', workspaceId)))).toContain(first);
  });
});

type Scope = { session: SessionContextValue; workspaceId?: string };
type Probe = ReturnType<typeof useRouteGroups>;

// Run render-phase updates on one mounted hook, as the existing wizard tests
// do for field events. The captured query functions are exercised separately.
function probes(scopes: Scope[]): Probe[] {
  const reads: Probe[] = [];
  function Driver() {
    const [index, advance] = useState(0);
    const scope = scopes[index];
    reads[index] = useRouteGroups(scope.session, scope.workspaceId);
    if (index < scopes.length - 1) advance(index + 1);
    return null;
  }
  render(<Driver />);
  return reads;
}
const scoped = (overrides: Partial<MeResponse> = {}): Scope => ({
  workspaceId, session: { ...session, me: { ...member, ...overrides } },
});

describe('existing group read provenance', () => {
  it('binds each actual read to an opaque page ticket and rotates it on scope changes', async () => {
    const reads = probes([
      scoped(), scoped({ scopes: [] }),
      { ...scoped(), workspaceId: otherWorkspace }, scoped({ tenant_id: otherWorkspace }),
      scoped({ user_id: 'another-user' }), scoped({ role: 'admin' }),
      scoped({ auth_method: 'api_key' }), scoped({ scopes: ['nodes:read'] }),
      { workspaceId, session: { ...session, error: new Error('session failed') } },
      { workspaceId, session: { ...session, status: 'unauthenticated' } },
      scoped(), { session: { ...session, me: { ...member, tenant_id: null, role: 'super_admin' } } },
    ]);
    expect(listGroups).not.toHaveBeenCalled();
    const out = await Promise.all(reads.map(({ queryFn }) => queryFn()));
    const [a, same, ...rest] = out.map((data) => data.previewRead);
    expect(typeof a).toBe('symbol');
    expect(a?.description).toBeUndefined();
    expect(same).toBe(a);
    expect(rest.slice(0, 6).every((ticket) => typeof ticket === 'symbol')).toBe(true);
    expect(rest.slice(6, 8)).toEqual([null, null]);
    const valid = [a, ...rest.slice(0, 6), ...rest.slice(8)];
    expect(new Set(valid).size).toBe(valid.length);
    expect(valid.every((ticket) => typeof ticket === 'symbol')).toBe(true);
    expect(out[0]).toEqual({ ...groupPage, previewRead: a });
    expect(groupPage).not.toHaveProperty('previewRead');
    expect(vi.mocked(listGroups).mock.calls).toEqual(out.map(() => []));
  });

  it('does not bless a deduplicated late read started under the preceding scope', async () => {
    const [oldRead, currentRead] = probes([scoped(), scoped({ user_id: 'new-user' })]);
    let finish!: (value: typeof groupPage) => void;
    vi.mocked(listGroups).mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
    const oldFetch = client.fetchQuery({ queryKey: groupKey, queryFn: oldRead.queryFn, staleTime: 0 });
    const joined = client.fetchQuery({ queryKey: groupKey, queryFn: currentRead.queryFn, staleTime: 0 });
    expect(listGroups).toHaveBeenCalledTimes(1);
    finish(groupPage);
    const oldData = await oldFetch;
    expect(await joined).toBe(oldData);
    const [newMount] = probes([scoped({ user_id: 'new-user' })]);
    expect(newMount.previewAllowed).toBe(false);
    expect(newMount.query.data?.items).toEqual(groupPage.items);
    const newData = await client.fetchQuery({ queryKey: groupKey, queryFn: currentRead.queryFn, staleTime: 0 });
    expect(newData.previewRead).not.toBe(oldData.previewRead);
    expect(listGroups).toHaveBeenCalledTimes(2);
  });

  it.each(['admin', 'portal'] as const)('keeps the existing page query and denies cached or failed reads (%s)', async (variant) => {
    client.setQueryData(ME_QUERY_KEY, { ...member, role: 'super_admin' });
    client.setQueryData(groupKey, groupPage);
    let wizardProps: ControlProps | undefined;
    let batchRead: BatchBarProps['groupsQueryFn'];
    function PageDriver() {
      const [opened, setOpened] = useState(false);
      const view = variant === 'admin' ? RoutesPage({}) : PortalHome();
      const nodes = controls(view);
      if (!opened) {
        click(en.actions.create)(nodes);
        setOpened(true);
      } else {
        wizardProps = nodes.find((node) => node.type === RouteWizard)?.props;
        batchRead = nodes.find((node) => node.type === BatchBar)?.props.groupsQueryFn;
      }
      return view;
    }
    const page = () => render(<SessionProvider capabilitiesOverride={['routes.create']}><PageDriver /></SessionProvider>);
    page();
    expect(wizardProps).toMatchObject({ groups: groupPage.items, showGroupAddress: false });
    expect(listGroups).not.toHaveBeenCalled();

    const queryFn = client.getQueryCache().find({ queryKey: groupKey, exact: true })?.options.queryFn;
    if (typeof queryFn !== 'function') throw new Error('Missing the real page query');
    if (variant === 'admin') expect(batchRead).toBeTypeOf('function');
    const accepted = await client.fetchQuery({ queryKey: groupKey, queryFn: batchRead ?? queryFn, staleTime: 0 });
    expect(accepted).toMatchObject({ items: groupPage.items });
    expect(typeof (accepted as Probe['query']['data'])?.previewRead).toBe('symbol');
    expect(vi.mocked(listGroups).mock.calls).toEqual([[]]);

    const denial = new ApiClientError({ code: 'FORBIDDEN', status: 403, message: 'synthetic forbidden' });
    vi.mocked(listGroups).mockRejectedValueOnce(denial);
    await expect(client.fetchQuery({ queryKey: groupKey, queryFn, staleTime: 0 })).rejects.toBe(denial);
    page();
    expect(wizardProps).toMatchObject({ groups: variant === 'portal' ? [] : groupPage.items, showGroupAddress: false });
    expect(listGroups).toHaveBeenCalledTimes(2);
  });
});
