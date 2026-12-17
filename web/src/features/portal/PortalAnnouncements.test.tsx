import { QueryClient, QueryClientProvider, QueryObserver } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError } from '../../api/client';
import enBilling from '../../locales/en/billing.json';
import enRoutes from '../../locales/en/routes.json';
import enStatus from '../../locales/en/status.json';
import zhBilling from '../../locales/zh/billing.json';
import zhRoutes from '../../locales/zh/routes.json';
import zhStatus from '../../locales/zh/status.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, SessionProvider } from '../auth/useSession';
import { routesPlugin } from '../routes';
import { statusKeys, type AnnouncementResponse } from '../status/statusApi';
import { portalAnnouncementsQuery, scheduleExpiry } from './PortalAnnouncements';

// Node-only Vitest has no shell aliases. Exercise the plugin's actual
// /portal element, session derivation, query options and response adapter.
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('@/features/auth/useSession', () => vi.importActual('../auth/useSession'));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe: vi.fn() }) }));
vi.mock('@/components/shared/FormField', () => ({ FormField: () => null }));
vi.mock('@/components/shared/HopChainBadge', () => ({ HopChainBadge: () => null }));
vi.mock('../routes/RoutesPage', () => ({ RoutesPage: () => null }));

const get = vi.hoisted(() => vi.fn());
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get },
}));

const resources = {
  en: { routes: enRoutes, status: enStatus, billing: enBilling },
  zh: { routes: zhRoutes, status: zhStatus, billing: zhBilling },
};
const me: MeResponse = {
  user_id: 'member-a', tenant_id: 'workspace-a', role: 'user', auth_method: 'session', scopes: [],
};
const options = portalAnnouncementsQuery({ userId: me.user_id, workspaceId: 'workspace-a' });
const now = '2026-05-01T12:00:00Z';
const future = '2026-05-01T12:00:02Z';

function notice(id: string, fields: Partial<AnnouncementResponse> = {}): AnnouncementResponse {
  return {
    id, title: id, body: 'example text', pinned: true, severity: 'info',
    publish_at: now, created_at: now, updated_at: now, created_by: 'hidden-author',
    ...fields,
  };
}

function page(items: AnnouncementResponse[], total = items.length) {
  return { items, total, page: 1, per_page: 20 };
}

let client: QueryClient;
const i18n = createInstance();
beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({ lng: 'en', resources });
  await i18n.changeLanguage('en');
  vi.useFakeTimers({ now: Date.parse(now) });
  get.mockReset();
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(ME_QUERY_KEY, me);
});
afterEach(() => {
  client.clear();
  vi.useRealTimers();
});

function portal() {
  const route = routesPlugin.routes?.find((entry) => entry.path === '/portal');
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <SessionProvider capabilitiesOverride={[]}>{route?.element}</SessionProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

describe('portal pinned announcement preview', () => {
  it.each(['zh', 'en'] as const)('shows only current global and own pins as text (%s)', async (locale) => {
    await i18n.changeLanguage(locale);
    const { routes, status } = resources[locale];
    client.setQueryData(options.queryKey, page([
      notice('out-of-scope', { workspace_id: 'workspace-b' }),
      notice('unpublished', { publish_at: future }),
      notice('expired', { expires_at: now }),
      notice('bad-start', { publish_at: 'invalid' }),
      notice('bad-end', { expires_at: 'invalid' }),
      notice('workspace-pin', { workspace_id: me.tenant_id, severity: 'critical', expires_at: future }),
      notice('global-pin', { body: '<em>plain</em>\nnext line' }),
      notice('explicit-global', { workspace_id: null, expires_at: null }),
      notice('not-pinned', { pinned: false }),
    ]));
    const html = portal();
    expect(html).toContain(`aria-label="${routes.portal.latestPinned}"`);
    expect(html).toContain(status.severity.critical);
    expect(html).toContain(status.announcementsPanel.expiresAt);
    expect(html).toContain('workspace-pin');
    expect(html).toContain('global-pin');
    expect(html).toContain('explicit-global');
    expect(html).toContain('&lt;em&gt;plain&lt;/em&gt;\nnext line');
    expect(html).not.toMatch(/<em>|hidden-author|out-of-scope|unpublished|expired|bad-start|bad-end|not-pinned/);
    expect(html).not.toContain(status.announcementForm.new);
    expect(html).not.toContain(status.announcementForm.edit);
    expect(html).toContain(routes.portal.myRoutes);
  });

  it('reads one default page, caps the summary and refreshes on shared invalidation', async () => {
    const rows = Array.from({ length: 20 }, (_, i) => notice(`pin-number-${i}`));
    get.mockResolvedValueOnce({ data: { data: page(rows, 1000) }, response: new Response() })
      .mockResolvedValueOnce({ data: { data: page([notice('updated-pin')]) }, response: new Response() });
    const observer = new QueryObserver(client, options);
    const unsubscribe = observer.subscribe(() => {});
    try {
      await observer.refetch();
      expect(get.mock.calls).toEqual([['/api/v1/announcements', { params: { query: {} } }]]);
      const html = portal();
      expect(html.match(/pin-number-\d+/g)).toEqual(['pin-number-0', 'pin-number-1', 'pin-number-2']);
      expect(options.refetchInterval).toBe(30_000);
      expect(options.refetchIntervalInBackground).toBe(false);
      await client.invalidateQueries({ queryKey: statusKeys.announcements });
      expect(get).toHaveBeenCalledTimes(2);
      expect(portal()).toContain('updated-pin');
      expect(portal()).not.toContain('pin-number-');
    } finally {
      unsubscribe();
    }
  });

  it('omits pending, empty and unpinned feeds without hiding the self-service controls', () => {
    expect(portal()).not.toContain(enRoutes.portal.latestPinned);
    for (const items of [[], [notice('ordinary', { pinned: false })]]) {
      client.setQueryData(options.queryKey, page(items));
      const html = portal();
      expect(html).not.toContain(enRoutes.portal.latestPinned);
      expect(html).not.toContain(enStatus.announcementsPanel.empty);
      expect(html).not.toContain('ordinary');
      expect(html).toContain(enRoutes.portal.exportPorts);
    }
  });

  it('does not mount an announcement query without an authenticated workspace', () => {
    client.clear();
    expect(portal()).not.toContain(enRoutes.portal.latestPinned);
    client.setQueryData(ME_QUERY_KEY, { ...me, tenant_id: null });
    expect(portal()).toContain(enRoutes.portal.noWorkspace);
    expect(client.getQueryCache().findAll({ queryKey: statusKeys.announcements })).toHaveLength(0);
    expect(get).not.toHaveBeenCalled();
  });

  it('never borrows a global pin from status, another login or another workspace', async () => {
    client.setQueryData(statusKeys.announcements, page([notice('status-only')]));
    expect(portal()).not.toContain('status-only');
    client.setQueryData(options.queryKey, page([notice('old-session')]));
    expect(portal()).toContain('old-session');
    client.setQueryData(ME_QUERY_KEY, { ...me, user_id: 'member-b' });
    expect(portal()).not.toContain('old-session');
    client.setQueryData(ME_QUERY_KEY, { ...me, tenant_id: 'workspace-b' });
    expect(portal()).not.toContain('old-session');
    client.setQueryData(ME_QUERY_KEY, me);
    const revoked = new ApiClientError({ status: 401, code: 'UNAUTHORIZED', message: 'raw-revocation' });
    await expect(client.fetchQuery({
      queryKey: ME_QUERY_KEY, queryFn: async () => { throw revoked; }, staleTime: 0,
    })).rejects.toBe(revoked);
    expect(portal()).not.toMatch(/old-session|raw-revocation/);
  });

  it.each([[401, 'en'], [401, 'zh'], [500, 'en'], [500, 'zh']] as const)(
    'hides stale content and localizes failed refreshes (%i, %s)',
    async (code, locale) => {
      await i18n.changeLanguage(locale);
      const { routes, status } = resources[locale];
      client.setQueryData(options.queryKey, page([notice('retained-pin')]));
      get.mockResolvedValueOnce({
        response: new Response(null, { status: code }),
        error: { code: code === 401 ? 'UNAUTHORIZED' : 'INTERNAL_ERROR', message: 'raw-service-message' },
      });
      await expect(client.fetchQuery(options)).rejects.toMatchObject({ status: code });
      expect(client.getQueryData(options.queryKey)).toBeDefined();
      const html = portal();
      expect(html).not.toMatch(/raw-service-message|retained-pin/);
      expect(html).not.toContain(status.announcementsPanel.loadError);
      expect(html).toContain(code === 401 ? status.errors.unauthorized : routes.portal.announcementsLoadError);
      expect(html).toContain(routes.portal.myRoutes);
    },
  );

  it('expires a pin between polls and promotes the next pin from the same page', () => {
    client.setQueryData(options.queryKey, page([
      notice('temporary', { expires_at: future }), notice('second'), notice('third'), notice('fourth'),
    ]));
    const refresh = vi.fn(() => portal());
    const cancel = scheduleExpiry(Date.parse(future), refresh);
    vi.advanceTimersByTime(1999);
    expect(refresh).not.toHaveBeenCalled();
    expect(portal()).toContain('temporary');
    expect(portal()).not.toContain('fourth');
    vi.advanceTimersByTime(1);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(refresh.mock.results[0].value).not.toContain('temporary');
    expect(refresh.mock.results[0].value).toContain('fourth');
    expect(get).not.toHaveBeenCalled();
    cancel();
  });

  it('bounds a long expiry timer and cancels it when leaving the portal', () => {
    const refresh = vi.fn();
    const cancel = scheduleExpiry(Date.now() + 3_000_000_000, refresh);
    vi.advanceTimersByTime(2_147_483_647);
    expect(refresh).not.toHaveBeenCalled();
    cancel();
    vi.advanceTimersByTime(1_000_000_000);
    expect(refresh).not.toHaveBeenCalled();
  });
});
