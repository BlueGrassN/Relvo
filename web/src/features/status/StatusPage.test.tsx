import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter, useRoutes } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import enCommon from '../../locales/en/common.json';
import enRoutes from '../../locales/en/routes.json';
import enStatus from '../../locales/en/status.json';
import zhCommon from '../../locales/zh/common.json';
import zhRoutes from '../../locales/zh/routes.json';
import zhStatus from '../../locales/zh/status.json';
import { ApiClientError } from '../../api/client';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, SessionProvider } from '../auth/useSession';
import { statusPlugin } from './index';
import { announcementWindowState } from './StatusPage';
import { statusKeys, type AnnouncementResponse, type PublicStatusResponse } from './statusApi';
import { announcementAdminKey, announcementManagementOptions, hasNextAnnouncementManagementPage } from './useStatus';

const request = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>(() => {
  throw new Error('Unexpected request while rendering status fixtures');
}));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: request, POST: request, PUT: request, PATCH: request, DELETE: request },
}));

const resources = {
  en: { common: enCommon, routes: enRoutes, status: enStatus },
  zh: { common: zhCommon, routes: zhRoutes, status: zhStatus },
};
type Locale = keyof typeof resources;

const member: MeResponse = {
  user_id: 'status-member', tenant_id: 'status-workspace', role: 'user', auth_method: 'session', scopes: [],
};
const node = { name: 'fixture-node', status: 'online', updated_at: '2026-04-29T20:05:22Z' };
const publicStatus: PublicStatusResponse = {
  generated_at: '2026-04-29T20:07:11Z',
  node_counts: { total: 1, online: 1, offline: 0, drain: 0, paused_quota: 0 },
  route_counts: { total: 0, active: 0, suspended: 0, expired_suspended: 0, quota_exceeded: 0, suspended_extension: 0 },
  sync_counts: { received: 0, bound: 0, total: 0, synced: 0, pending: 0, failed: 0 },
  nodes: [node],
};
const announcement = {
  id: 'fixture-notice', title: 'Fixture notice', body: 'Example notice', severity: 'info', pinned: true,
  publish_at: '2026-04-28T20:04:33Z', expires_at: '2026-04-30T20:03:44Z',
  created_at: '2026-04-28T20:04:33Z', updated_at: '2026-04-28T20:04:33Z',
} satisfies AnnouncementResponse;

function StatusRoutes() {
  return useRoutes(statusPlugin.routes ?? []);
}

function normalizeWhitespace(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

async function renderStatus(
  locale: Locale,
  data = publicStatus,
  items: AnnouncementResponse[] = [announcement],
): Promise<string[]> {
  const i18n = createInstance();
  await i18n.init({ lng: locale, resources, interpolation: { escapeValue: false } });
  const client = new QueryClient({ defaultOptions: { queries: { enabled: false } } });
  client.setQueryData(ME_QUERY_KEY, member);
  client.setQueryData(statusKeys.public, data);
  client.setQueryData(statusKeys.announcements, { items, total: items.length, page: 1, per_page: 50 });
  try {
    const html = renderToStaticMarkup(
      <I18nextProvider i18n={i18n}>
        <QueryClientProvider client={client}>
          <SessionProvider capabilitiesOverride={[]}>
            <MemoryRouter initialEntries={['/status']}>
              <StatusRoutes />
            </MemoryRouter>
          </SessionProvider>
        </QueryClientProvider>
      </I18nextProvider>,
    );
    expect(request).not.toHaveBeenCalled();
    return Array.from(html.matchAll(/<p\b[^>]*>(.*?)<\/p>/gs), ([, contents]) =>
      normalizeWhitespace(contents.replace(/<[^>]*>/g, '')),
    );
  } finally {
    client.clear();
  }
}

function textAfterLabel(paragraphs: string[], label: string): string {
  const prefix = `${label} `;
  const paragraph = paragraphs.find((text) => text.startsWith(prefix));
  expect(paragraph, label).toBeDefined();
  return paragraph?.slice(prefix.length) ?? '';
}

function expectLocalTimestamp(text: string, locale: Locale, iso: string) {
  const instant = new Date(iso);
  const localDate = new Intl.DateTimeFormat(locale, { dateStyle: 'medium' }).format(instant);
  const clockParts = new Intl.DateTimeFormat(locale, { timeStyle: 'medium' }).formatToParts(instant);
  const clockPattern = normalizeWhitespace(clockParts.map(({ type, value }) =>
    type === 'hour' && /^0?[0-9]$/.test(value)
      ? `0?${Number(value)}`
      : value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
  ).join(''));
  const zone = new Intl.DateTimeFormat(locale, { hour: 'numeric', timeZoneName: 'short' })
    .formatToParts(instant)
    .find((part) => part.type === 'timeZoneName')?.value;
  if (!zone) throw new Error('Test runtime did not return a short time zone');
  // ICU can change the zone position and hour padding in the combined format.
  expect(text).toContain(normalizeWhitespace(localDate));
  expect(text).toMatch(new RegExp(`(?<!\\d)${clockPattern}(?!\\d)`));
  expect(` ${normalizeWhitespace(text)} `).toContain(` ${normalizeWhitespace(zone)} `);
}

describe('/status timestamps', () => {
  it.each(['en', 'zh'] as const)('renders all four timestamps in local time with seconds and a zone (%s)', async (locale) => {
    const { status } = resources[locale];
    const paragraphs = await renderStatus(locale);

    const generated = textAfterLabel(paragraphs, status.summary.lastUpdated.replace(' {{when}}', ''));
    const updated = textAfterLabel(paragraphs, status.nodesPanel.updatedAt.replace(' {{when}}', ''));
    const [published, expires = ''] = textAfterLabel(paragraphs, status.announcementsPanel.publishAt)
      .split(` · ${status.announcementsPanel.expiresAt} `);

    expectLocalTimestamp(generated, locale, publicStatus.generated_at);
    expectLocalTimestamp(updated, locale, node.updated_at);
    expectLocalTimestamp(published, locale, announcement.publish_at);
    expectLocalTimestamp(expires, locale, announcement.expires_at);
  });

  it('leaves invalid timestamps readable and preserves the no-date fallbacks', async () => {
    const paragraphs = await renderStatus('en', {
      ...publicStatus,
      generated_at: 'invalid-status-time',
      nodes: [
        { ...node, updated_at: 'invalid-node-time' },
        { name: 'unsynced-node', status: 'offline', updated_at: null },
      ],
    }, [
      { ...announcement, publish_at: 'invalid-publish-time', expires_at: null },
      { ...announcement, id: 'bad-expiry', publish_at: 'other-publish-time', expires_at: 'invalid-expiry-time' },
    ]);
    const { summary, nodesPanel, announcementsPanel } = enStatus;
    expect(paragraphs).toContain(`${summary.lastUpdated.replace('{{when}}', 'invalid-status-time')} ${summary.stale}`);
    expect(paragraphs).toContain(nodesPanel.updatedAt.replace('{{when}}', 'invalid-node-time'));
    expect(paragraphs).toContain(nodesPanel.neverSynced);
    expect(paragraphs).toContain(`${announcementsPanel.publishAt} invalid-publish-time`);
    expect(paragraphs).toContain(`${announcementsPanel.publishAt} other-publish-time · ${announcementsPanel.expiresAt} invalid-expiry-time`);
  });
});

describe('/status announcement management', () => {
  const admin: MeResponse = { ...member, role: 'super_admin', auth_method: 'cookie' };
  function opening(id: string, page = 1) {
    const actorKey = announcementAdminKey(admin);
    if (!actorKey) throw new Error('Missing synthetic admin');
    return { actorKey, openingId: id, page, ticket: Symbol() };
  }
  function reply(page = 1, total = 1, per_page = 50) {
    return { data: { data: { items: [announcement], total, page, per_page } }, response: new Response() };
  }

  it('uses a distinct, non-polling first page with a fresh ticket for each opening', async () => {
    const client = new QueryClient();
    client.setQueryData(ME_QUERY_KEY, admin);
    const first = opening('first');
    const second = opening('second');
    const options = announcementManagementOptions(client, first);
    const next = announcementManagementOptions(client, second);
    try {
      expect(options.queryKey).not.toEqual(statusKeys.announcements);
      expect(next.queryKey).not.toEqual(options.queryKey);
      expect(options).toMatchObject({
        gcTime: 0, retry: false, refetchInterval: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
      });
      request.mockResolvedValueOnce(reply());
      await expect(client.fetchQuery(options)).resolves.toMatchObject({ items: [announcement], managementTicket: first.ticket });
      expect(client.getQueryData(next.queryKey)).toBeUndefined();
      expect(client.getQueryData(statusKeys.announcements)).toBeUndefined();
      expect(request.mock.calls).toEqual([
        ['/api/v1/announcements', { params: { query: { page: 1, per_page: 50, include_inactive: true } } }],
      ]);
    } finally {
      client.clear();
      request.mockClear();
    }
  });

  it('validates the selected page and carries its ticket on the existing management read', async () => {
    const client = new QueryClient();
    client.setQueryData(ME_QUERY_KEY, admin);
    const read = opening('second-page', 2);
    const options = announcementManagementOptions(client, read);
    try {
      expect(options.queryKey).not.toEqual(announcementManagementOptions(client, { ...read, page: 1 }).queryKey);
      request.mockResolvedValueOnce(reply(1, 51)).mockResolvedValueOnce(reply(2, 51, 49)).mockResolvedValueOnce(reply(2, 51));
      for (let i = 0; i < 2; i += 1) {
        await expect(client.fetchQuery(options)).rejects.toThrow();
        expect(client.getQueryData(options.queryKey)).toBeUndefined();
      }
      await expect(client.fetchQuery(options)).resolves.toMatchObject({ page: 2, managementTicket: read.ticket });
      expect(request).toHaveBeenCalledTimes(3);
      expect(request).toHaveBeenNthCalledWith(1, '/api/v1/announcements', { params: { query: { page: 2, per_page: 50, include_inactive: true } } });
    } finally {
      client.clear();
      request.mockClear();
    }
  });

  it('allows Next only for a trusted, safe total above the page and below the page-number ceiling', () => {
    const client = new QueryClient();
    const read = opening('count', 2);
    const { queryKey } = announcementManagementOptions(client, read);
    const page = { page: 2, per_page: 50, items: [announcement], managementTicket: read.ticket };
    try {
      for (const total of [undefined, '101', 100, 100.5, Number.MAX_SAFE_INTEGER + 1]) {
        client.setQueryData(queryKey, { ...page, total });
        expect(hasNextAnnouncementManagementPage(client, read)).toBe(false);
      }
      client.setQueryData(queryKey, { ...page, total: 101 });
      expect(hasNextAnnouncementManagementPage(client, read)).toBe(true);
      expect(hasNextAnnouncementManagementPage(client, { ...read, ticket: Symbol() })).toBe(false);
      const ceiling = opening('ceiling', 0xffff_ffff);
      client.setQueryData(announcementManagementOptions(client, ceiling).queryKey, {
        ...page, page: ceiling.page, total: Number.MAX_SAFE_INTEGER, managementTicket: ceiling.ticket,
      });
      expect(hasNextAnnouncementManagementPage(client, ceiling)).toBe(false);
    } finally {
      client.clear();
    }
  });

  it('does not read on stale admin credentials retained after an auth error', async () => {
    const client = new QueryClient();
    client.setQueryData(ME_QUERY_KEY, admin);
    const failure = new ApiClientError({ code: 'INTERNAL_ERROR', status: 500, message: 'synthetic auth error' });
    try {
      await expect(client.fetchQuery({
        queryKey: ME_QUERY_KEY, queryFn: async () => { throw failure; }, retry: false, staleTime: 0,
      })).rejects.toBe(failure);
      expect(client.getQueryData(ME_QUERY_KEY)).toEqual(admin);
      await expect(client.fetchQuery(announcementManagementOptions(client, opening('retained')))).rejects.toThrow();
      expect(request).not.toHaveBeenCalled();
    } finally {
      client.clear();
      request.mockClear();
    }
  });

  it('discards a management reply after its actor loses the role', async () => {
    const client = new QueryClient();
    client.setQueryData(ME_QUERY_KEY, admin);
    const options = announcementManagementOptions(client, opening('retired'));
    try {
      request.mockImplementationOnce(async () => {
        client.setQueryData(ME_QUERY_KEY, { ...admin, role: 'user' });
        return reply();
      });
      await expect(client.fetchQuery(options)).rejects.toThrow();
      expect(client.getQueryData(options.queryKey)).toBeUndefined();
      expect(request).toHaveBeenCalledTimes(1);
    } finally {
      client.clear();
      request.mockClear();
    }
  });

  it('labels the publication boundary inclusively and the expiration boundary exclusively', () => {
    const start = Date.parse(announcement.publish_at);
    const end = Date.parse(announcement.expires_at);
    expect(announcementWindowState(announcement, start - 1)).toBe('scheduled');
    expect(announcementWindowState(announcement, start)).toBe('effective');
    expect(announcementWindowState(announcement, end - 1)).toBe('effective');
    expect(announcementWindowState(announcement, end)).toBe('expired');
    expect(announcementWindowState({ ...announcement, expires_at: null }, end)).toBe('effective');
    expect(announcementWindowState({ ...announcement, publish_at: 'invalid' }, start)).toBe('unknown');
    expect(announcementWindowState({ ...announcement, publish_at: '2026-02-30T00:00:00Z' }, start)).toBe('unknown');
    expect(announcementWindowState({ ...announcement, expires_at: '' }, start)).toBe('unknown');
    expect(announcementWindowState({ ...announcement, expires_at: announcement.publish_at }, start)).toBe('unknown');
  });
});
