import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { PanelEventsProvider } from '../../app/PanelEvents';
import { ShellContext, viewModeForRole, type ShellContextValue } from '../../app/shellContext';
import { SessionProvider, ME_QUERY_KEY } from '../auth/useSession';
import type { MeResponse } from '../auth/authApi';
import { routesPlugin } from '../routes';
import { RoutesPage } from '../routes/RoutesPage';
import { QuotaJump } from '../routes/QuotaJump';
import { grantPolicyActor } from '../routes/useGrantPolicyChoice';
import { quotaPageKey } from '../routes/useQuotaPagination';
import type { PageResponse, QuotaGrantResponse, QuotaPolicyResponse } from '../routes/routesApi';
import enBilling from '../../locales/en/billing.json';
import enCommon from '../../locales/en/common.json';
import enRoutes from '../../locales/en/routes.json';
import enStatus from '../../locales/en/status.json';
import zhBilling from '../../locales/zh/billing.json';
import zhCommon from '../../locales/zh/common.json';
import zhRoutes from '../../locales/zh/routes.json';
import zhStatus from '../../locales/zh/status.json';
import { watchQuotaClock } from './PortalQuota';
import { portalReadKeys } from './portalEvents';

// Standalone Vitest lacks the app's @ alias. Bridge the registered pages'
// dependency graph to the same actual modules used by the SSR providers.
vi.mock('@/app/PanelEvents', () => vi.importActual('../../app/PanelEvents'));
vi.mock('@/app/shellContext', () => vi.importActual('../../app/shellContext'));
vi.mock('@/app/plugins', () => vi.importActual('../../app/plugins'));
vi.mock('@/features/auth/useSession', () => vi.importActual('../auth/useSession'));
vi.mock('@/components/shared/DataTable', () => vi.importActual('../../components/shared/DataTable'));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('@/components/shared/HopChainBadge', () => vi.importActual('../../components/shared/HopChainBadge'));
vi.mock('@/lib/utils', () => vi.importActual('../../lib/utils'));
vi.mock('@/api/client', () => vi.importActual('../../api/client'));

const network = vi.hoisted(() => vi.fn(() => { throw new Error('Unexpected network call'); }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '', apiBasePath: '/api/v1' }) }));
vi.mock('openapi-fetch', () => ({
  default: () => ({
    use: () => undefined, GET: network, POST: network, PUT: network, PATCH: network, DELETE: network,
  }),
}));

const i18n = createInstance();
const now = Date.parse('2026-06-10T12:00:00Z');
const workspaceA = '00000000-0000-4000-8000-000000000001';
const workspaceB = '00000000-0000-4000-8000-000000000002';
const reset = '2026-07-01T00:00:00Z';
const userId = '00000000-0000-4000-8000-000000000003';
const policiesKey = portalReadKeys.policies(workspaceA, userId, 1);
const shell: Omit<ShellContextValue, 'viewMode'> = {
  setViewMode: () => undefined,
  theme: 'dark',
  toggleTheme: () => undefined,
  paletteOpen: false,
  setPaletteOpen: () => undefined,
  registerPaletteCommand: () => () => undefined,
};
let client: QueryClient;

function grant(id: string, change: Partial<QuotaGrantResponse> = {}): QuotaGrantResponse {
  return {
    id, workspace_id: workspaceA, read_only: false, policy_id: 'test-policy',
    total_bytes: 1_000, used_bytes: 250, reset_at: reset,
    ...change,
  };
}

function loadGrants(items: QuotaGrantResponse[], workspaceId = workspaceA, total = items.length) {
  client.setQueryData<PageResponse<QuotaGrantResponse>>(portalReadKeys.grants(workspaceId, userId, 1), {
    items, total, page: 1, per_page: 20,
  });
}

function policy(name: string): QuotaPolicyResponse {
  return {
    id: name, name, traffic_limit_bytes: 500,
    max_rules: 10, max_ports: 10, allowed_ingress_group_ids: [], allowed_egress_group_ids: [],
    allow_direct: true, allow_udp: false, reset_cycle: 'none', cutoff_mode: 'hard_cut',
  };
}

function loadPolicies(items: QuotaPolicyResponse[], total = items.length) {
  client.setQueryData<PageResponse<QuotaPolicyResponse>>(policiesKey, { items, total, page: 1, per_page: 20 });
}

async function failCachedRead(queryKey: readonly unknown[], expectedData: object) {
  const error = new Error('Synthetic internal quota error');
  await expect(client.fetchQuery({
    queryKey, queryFn: () => Promise.reject(error), retry: false, staleTime: 0,
  })).rejects.toBe(error);
  expect(client.getQueryState(queryKey)?.status).toBe('error');
  expect(client.getQueryData(queryKey)).toMatchObject(expectedData);
}

function identity(tenant_id: string, role: string): MeResponse {
  return { user_id: userId, tenant_id, role, scopes: [], auth_method: 'session' };
}

function renderPath(path: '/portal' | '/routes', workspaceId = workspaceA, role = 'user', grantSetup = false): string {
  const entry = routesPlugin.routes?.find((route) => route.path === path);
  if (!entry) throw new Error(`Missing routes plugin entry: ${path}`);
  client.setQueryData(ME_QUERY_KEY, identity(workspaceId, role));
  const html = renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <SessionProvider capabilitiesOverride={[]}>
          <PanelEventsProvider>
            <ShellContext.Provider value={{ ...shell, viewMode: viewModeForRole(role) }}>
              <MemoryRouter initialEntries={[path]}>
                <Routes><Route path={entry.path} element={grantSetup
                  ? <RoutesPage setup={{ task: 'grant', banner: null, current: () => true }} />
                  : entry.element} /></Routes>
              </MemoryRouter>
            </ShellContext.Provider>
          </PanelEventsProvider>
        </SessionProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
  expect(html).toContain(i18n.t(path === '/portal' ? 'routes:portal.title' : 'routes:title'));
  return html;
}

function valuesFor(html: string, label: string): string[] {
  return [...html.matchAll(/<dt[^>]*>([^<]*)<\/dt><dd>([^<]*)<\/dd>/g)]
    .filter((match) => match[1] === label)
    .map((match) => match[2]);
}

beforeAll(async () => {
  await i18n.init({
    lng: 'en', fallbackLng: 'en',
    resources: {
      en: { billing: enBilling, common: enCommon, routes: enRoutes, status: enStatus },
      zh: { billing: zhBilling, common: zhCommon, routes: zhRoutes, status: zhStatus },
    },
  });
});

beforeEach(async () => {
  await i18n.changeLanguage('en');
  vi.useFakeTimers();
  vi.setSystemTime(now);
  network.mockClear();
  vi.stubGlobal('fetch', network);
  client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity, gcTime: Infinity } },
  });
});

afterEach(() => {
  client.clear();
  vi.clearAllTimers();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  expect(network).not.toHaveBeenCalled();
});

describe('quota navigation under a panel base path', () => {
  it('defers quota data until expansion but opens it directly in grant setup', () => {
    const html = renderPath('/routes', workspaceA, 'super_admin');
    expect(html).not.toContain('href="#rule-quotas"');
    expect(html).toMatch(/<details class="rv-card rt-quota-tools"><summary>[\s\S]*?<\/summary><\/details>/i);
    expect(html).not.toContain('id="rule-quotas"');
    expect(renderPath('/routes', workspaceA, 'super_admin', true))
      .toMatch(/<details class="rv-card rt-quota-tools" open=""><summary>[\s\S]*?<\/summary><section id="rule-quotas" tabindex="-1"/i);
  });

  it('moves focus within /portal without resolving a fragment against <base>', () => {
    const target = 'portal-balance';
    const html = renderPath('/portal', workspaceA, 'user');
    expect(html).not.toContain(`href="#${target}"`);
    expect(html).toMatch(new RegExp(`<button[^>]+type="button"[^>]+aria-controls="${target}"`));
    expect(html).toMatch(new RegExp(`<section[^>]+id="${target}"[^>]+tabindex="-1"`, 'i'));

    const section = { focus: vi.fn(), scrollIntoView: vi.fn() };
    const getElementById = vi.fn(() => section);
    vi.stubGlobal('document', { baseURI: 'https://example.test/prefix/', getElementById });
    const button = QuotaJump({ target, label: enBilling.title, className: 'rv-btn' });
    button.props.onClick();
    expect(getElementById).toHaveBeenCalledWith(target);
    expect(section.focus).toHaveBeenCalledWith({ preventScroll: true });
    expect(section.scrollIntoView).toHaveBeenCalledWith({ block: 'start' });
  });
});

describe('ordinary user quota at /portal', () => {
  it('renders a read-only allocation without interpreting application-specific metadata', () => {
    const entry = grant('restricted', { read_only: true, metadata: { label: 'untrusted label' } });
    loadGrants([entry]);
    loadPolicies([]);
    const html = renderPath('/portal');
    expect(html).toContain(enBilling.quota.readOnly);
    expect(html).not.toContain('untrusted label');
    loadGrants([{ ...entry, read_only: false }]);
    expect(renderPath('/portal')).not.toContain(enBilling.quota.readOnly);
  });

  it.each(['en', 'zh'] as const)('distinguishes each pending source from a confirmed empty response (%s)', async (locale) => {
    await i18n.changeLanguage(locale);
    const copy = (locale === 'zh' ? zhBilling : enBilling).portalQuota;
    const pending = renderPath('/portal');
    expect(pending).toContain(copy.grants.pending);
    expect(pending).toContain(copy.policies.pending);
    expect(pending).not.toContain(copy.grants.empty);
    expect(pending).not.toContain(copy.policies.empty);

    loadGrants([]);
    const mixed = renderPath('/portal');
    expect(mixed).toContain(copy.grants.empty);
    expect(mixed).toContain(copy.policies.pending);
    expect(mixed).not.toContain(copy.policies.empty);

    loadPolicies([]);
    const empty = renderPath('/portal');
    expect(empty).toContain(copy.grants.empty);
    expect(empty).toContain(copy.policies.empty);
    expect(empty).not.toContain(copy.grants.pending);
    expect(empty).not.toContain(copy.policies.pending);
    expect(valuesFor(empty, copy.remaining)).toEqual([]);
  });

  it('never interprets a placeholder or a positive total without rows as a confirmed balance', () => {
    const copy = enBilling.portalQuota;
    const grantKey = portalReadKeys.grants(workspaceA, userId, 1);
    client.setQueryDefaults(grantKey, {
      placeholderData: { items: [grant('placeholder')], total: 1, page: 1, per_page: 20 },
    });
    const placeholder = policy('Placeholder policy only');
    client.setQueryDefaults(policiesKey, {
      placeholderData: { items: [placeholder], total: 1, page: 1, per_page: 20 },
    });
    const loading = renderPath('/portal');
    expect(loading).toContain(copy.grants.pending);
    expect(loading).toContain(copy.policies.pending);
    expect(loading).not.toContain(placeholder.name);
    expect(valuesFor(loading, copy.remaining)).toEqual([]);

    loadGrants([], workspaceA, 2);
    loadPolicies([], 3);
    const unavailable = renderPath('/portal');
    expect(unavailable).toContain(copy.grants.unavailable);
    expect(unavailable).toContain(copy.policies.unavailable);
    expect(unavailable).not.toContain(copy.grants.empty);
    expect(unavailable).not.toContain(copy.policies.empty);
  });

  it('hides retained rows on a failed refresh and keeps the other successful source', async () => {
    const copy = enBilling.portalQuota;
    const earlierPolicy = policy('Earlier quota policy');
    loadGrants([grant('zero', { total_bytes: 0, used_bytes: 0 })], workspaceA, 4);
    loadPolicies([earlierPolicy]);
    await failCachedRead(policiesKey, { items: [earlierPolicy] });
    const grantsOnly = renderPath('/portal');
    expect(grantsOnly).toContain(copy.policies.unavailable);
    expect(grantsOnly).not.toContain(earlierPolicy.name);
    expect(valuesFor(grantsOnly, copy.remaining)).toEqual(['0 B']);
    expect(valuesFor(grantsOnly, enBilling.quota.used)).toEqual(['0 B']);
    expect(valuesFor(grantsOnly, enBilling.quota.limit)).toEqual(['0 B']);

    const earlierGrant = grant('stale', { total_bytes: 487 });
    const recoveredPolicy = policy('Recovered quota policy');
    loadGrants([earlierGrant]);
    loadPolicies([recoveredPolicy]);
    await failCachedRead(portalReadKeys.grants(workspaceA, userId, 1), { items: [earlierGrant] });
    const policiesOnly = renderPath('/portal');
    expect(policiesOnly).toContain(copy.grants.unavailable);
    expect(policiesOnly).toContain(recoveredPolicy.name);
    expect(policiesOnly).not.toContain('237 B');
    expect(policiesOnly).not.toContain('Synthetic internal quota error');
    expect(valuesFor(policiesOnly, copy.remaining)).toEqual([]);
  });

  it('preserves order and usage; marks past and both equivalent exact-boundary timestamps expired', () => {
    loadGrants([
      grant('past', { expires_at: '2026-06-10T11:59:59Z' }),
      grant('later', { expires_at: '2026-06-11T00:00:00Z' }),
      grant('boundary-utc', { expires_at: '2026-06-10T12:00:00Z' }),
      grant('boundary-offset', { expires_at: '2026-06-10T20:00:00+08:00' }),
      grant('permanent', { used_bytes: 90 }),
      grant('null-expiry', { expires_at: null, used_bytes: 80 }),
      grant('exhausted', { expires_at: '2026-06-11T00:00:00Z', used_bytes: 1_000 }),
      grant('overused', { expires_at: null, used_bytes: 1_100 }),
    ], workspaceA, 500);
    const html = renderPath('/portal');

    expect(valuesFor(html, enBilling.portalQuota.remaining)).toEqual([
      '0 B', '750 B', '0 B', '0 B', '910 B', '920 B', '0 B', '0 B',
    ]);
    expect(valuesFor(html, enBilling.quota.used).slice(0, 4)).toEqual(Array(4).fill('250 B'));
    expect(valuesFor(html, enBilling.quota.limit)).toEqual(Array(8).fill('1,000 B'));
    expect(html.match(/>Expired<\/strong>/g)).toHaveLength(3);
    expect(html.match(/>No expiry date<\/span>/g)).toHaveLength(3);
    expect(html).toContain('role="progressbar" aria-valuenow="25"');
    expect(html).toContain(new Date(now).toLocaleString('en'));
    expect(html).toContain(new Date(reset).toLocaleString('en'));
    expect(html).toContain('Expiry is based on your device&#x27;s clock.');
    expect(html).not.toContain(enBilling.quota.write.adjust);
  });

  it('keeps invalid, empty, zoneless and impossible dates unknown, not permanent or usable', async () => {
    await i18n.changeLanguage('zh');
    const bad = ['', 'n/a', '2026-06-11', '2026-06-11T00:00:00',
      '2026-02-29T12:00:00Z', '2026-06-31T12:00:00+08:00',
      '2026-06-10T24:00:00Z', '2026-06-10T12:00:00+25:00', '2026-06-11T00:00:00Z\n'];
    loadGrants(bad.map((expires_at, index) => grant(String(index), { expires_at })));
    const html = renderPath('/portal');

    expect(valuesFor(html, zhBilling.portalQuota.remaining)).toEqual(bad.map(() => '—'));
    expect(html.match(/到期时间未知/g)).toHaveLength(bad.length);
    expect(html).toContain(zhBilling.portalQuota.deviceClock);
    expect(html).not.toContain(zhBilling.portalQuota.noExpiry);
    expect(html).not.toContain(zhBilling.portalQuota.expired);
    expect(html).not.toContain('Invalid Date');
  });

  it('does not expire a sub-millisecond future instant one clock tick early', () => {
    loadGrants([grant('fraction', { expires_at: '2026-06-10T12:00:00.000000001Z' })]);
    expect(valuesFor(renderPath('/portal'), enBilling.portalQuota.remaining)).toEqual(['750 B']);
    vi.advanceTimersByTime(1);
    expect(valuesFor(renderPath('/portal'), enBilling.portalQuota.remaining)).toEqual(['0 B']);
  });

  it('reads only the current workspace and does not infer a balance before it loads', () => {
    loadGrants([grant('old', { expires_at: '2026-06-09T00:00:00Z' })]);
    expect(valuesFor(renderPath('/portal'), enBilling.portalQuota.remaining)).toEqual(['0 B']);
    expect(renderPath('/portal', workspaceB)).not.toContain(enBilling.portalQuota.remaining);
    loadGrants([grant('other', { workspace_id: workspaceB, used_bytes: 934 })], workspaceB);
    expect(valuesFor(renderPath('/portal', workspaceB), enBilling.portalQuota.remaining)).toEqual(['66 B']);
  });

  it.each(['user', 'super_admin'])('preserves /routes balance and permissions when shown for %s', (role) => {
    const row = grant('past', { expires_at: '2026-06-09T00:00:00Z' });
    loadGrants([row]);
    if (role === 'super_admin') {
      // A portal balance alone cannot populate an administrator's write controls.
      const portalOnly = renderPath('/routes', workspaceA, role, true);
      expect(portalOnly).not.toContain(enBilling.quota.write.adjust);
      const actor = grantPolicyActor(identity(workspaceA, role));
      if (!actor) throw new Error('Missing administrator');
      const scope = { actor, workspaceId: workspaceA, epoch: 0 };
      client.setQueryData(quotaPageKey('grants', { scope, page: 1, per_page: 10 }),
        { items: [row], total: 1, page: 1, per_page: 10 });
    }
    if (role === 'user') {
      expect(renderPath('/routes')).not.toContain(enBilling.quota.remaining);
      client.setQueryData(['quota-grants', workspaceA], { items: [row], total: 1, page: 1, per_page: 200 });
    }
    const html = renderPath('/routes', workspaceA, role, role === 'super_admin');
    expect(valuesFor(html, enBilling.quota.remaining)).toEqual(['750 B']);
    expect(html).not.toContain(enBilling.portalQuota.remaining);
    expect(html.includes(enBilling.quota.write.adjust)).toBe(role === 'super_admin');
  });
});

describe('local quota clock', () => {
  it('refreshes at the cutoff without a query or timer tick before the deadline', () => {
    vi.stubGlobal('document', Object.assign(new EventTarget(), { visibilityState: 'visible' }));
    loadGrants([grant('soon', { expires_at: '2026-06-10T12:00:02Z' })]);
    const remaining = () => valuesFor(renderPath('/portal'), enBilling.portalQuota.remaining);
    const refresh = vi.fn(remaining);
    const stop = watchQuotaClock(now + 2_000, refresh);
    try {
      vi.advanceTimersByTime(1_999);
      expect(remaining()).toEqual(['750 B']);
      expect(refresh).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(refresh).toHaveBeenCalledTimes(1);
      expect(refresh.mock.results[0].value).toEqual(['0 B']);
    } finally {
      stop();
    }
  });

  it('rechecks on visibility and cleans up timers and listeners when the scope changes', () => {
    const doc = Object.assign(new EventTarget(), { visibilityState: 'hidden' });
    vi.stubGlobal('document', doc);
    const oldScope = vi.fn();
    const nextScope = vi.fn();
    const stopOld = watchQuotaClock(now + 2_000, oldScope);
    stopOld();
    const stopNext = watchQuotaClock(now + 5_000, nextScope);
    try {
      vi.advanceTimersByTime(2_000);
      doc.dispatchEvent(new Event('visibilitychange'));
      expect(nextScope).not.toHaveBeenCalled();
      doc.visibilityState = 'visible';
      doc.dispatchEvent(new Event('visibilitychange'));
      expect(oldScope).not.toHaveBeenCalled();
      expect(nextScope).toHaveBeenCalledTimes(1);
    } finally {
      stopNext();
    }
    vi.advanceTimersByTime(5_000);
    doc.dispatchEvent(new Event('visibilitychange'));
    expect(oldScope).not.toHaveBeenCalled();
    expect(nextScope).toHaveBeenCalledTimes(1);
  });
});
