import { QueryClient } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import en from '../../../locales/en/nodes.json';
import zh from '../../../locales/zh/nodes.json';
import type { MeResponse } from '../../auth/authApi';
import { ME_QUERY_KEY } from '../../auth/useSession';
import { RingLogDialog } from './RingLogDialog';
import { createRingLogViewer, ringLogActor, type RingLogView } from './ringLog';

// Keep the actual openapi-fetch client, URL serialization and envelope handling.
// Intercept its fetch at module initialization so nothing can leave this process.
const network = vi.hoisted(() => {
  const fn = vi.fn<(request: Request) => Promise<Response>>();
  vi.stubGlobal('fetch', fn);
  return fn;
});
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: 'https://panel.invalid/mount' }) }));

const admin: MeResponse = {
  user_id: 'user-a', tenant_id: 'workspace-a', role: 'super_admin', auth_method: 'cookie-session',
  scopes: ['nodes.read', 'diag:run'],
};
const node = { id: '11111111-1111-4111-8111-111111111111', name: 'Edge A' };
const other = { id: '22222222-2222-4222-8222-222222222222', name: 'Edge B' };
const line = { timestamp: '2026-12-12T07:00:00Z', level: 'warn', target: 'worker', message: '<script>fixture</script>' };
const actor = String(ringLogActor(admin));
const i18n = createInstance();
const resources = { en: { nodes: en }, zh: { nodes: zh } };
let client: QueryClient;
let viewer: ReturnType<typeof createRingLogViewer>;
let stop: () => void;

function snapshot(entries: unknown[] = [line], nodeId = node.id) {
  return Response.json({ data: { node_id: nodeId, entries } });
}

function current(): RingLogView {
  const view = viewer.getSnapshot();
  if (!view) throw new Error('Expected an open viewer');
  return view;
}

function render() {
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}><RingLogDialog view={current()} viewer={viewer} /></I18nextProvider>,
  );
}

function delayRead() {
  let reply!: (response: Response) => void;
  network.mockReturnValueOnce(new Promise<Response>((resolve) => { reply = resolve; }));
  const read = viewer.load(current());
  return {
    read, reply,
    async request() {
      await vi.waitFor(() => expect(network).toHaveBeenCalledTimes(1));
      return network.mock.calls[0][0];
    },
  };
}

beforeAll(async () => { await i18n.init({ lng: 'en', resources }); });
beforeEach(() => {
  network.mockReset();
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(ME_QUERY_KEY, admin);
  viewer = createRingLogViewer(client);
  stop = viewer.subscribe(() => {});
  viewer.open(node, actor);
});
afterEach(() => {
  stop();
  client.clear();
  vi.useRealTimers();
});
afterAll(() => vi.unstubAllGlobals());

describe('explicit operator snapshots', () => {
  it('requires a verified rule id on every entry when reading one rule', async () => {
    viewer.open(node, actor, other.id);
    network.mockResolvedValueOnce(snapshot([{ ...line, route_id: other.id }]));
    await viewer.load(current());
    const request = network.mock.calls[0][0];
    expect(new URL(request.url).searchParams.get('route_id')).toBe(other.id);
    expect(current().result.status).toBe('ready');
    for (const foreign of [line, { ...line, route_id: node.id }]) {
      network.mockResolvedValueOnce(snapshot([{ ...line, route_id: other.id }, foreign]));
      await viewer.load(current());
      expect(current().result).toEqual({ status: 'failed', errorKey: 'log.invalid' });
    }
    expect(client.getQueryCache().getAll()).toHaveLength(1);
  });

  it('uses a bounded GET only on request, with no React Query payload or browser cache', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-12T07:01:00Z'));
    viewer.filter(current(), { minutes: 5, level: 'warn', limit: 20 });
    expect(network).not.toHaveBeenCalled();
    network.mockResolvedValueOnce(snapshot());
    await viewer.load(current());
    expect(network).toHaveBeenCalledTimes(1);
    const request = network.mock.calls[0][0];
    expect(request.method).toBe('GET');
    expect(request.cache).toBe('no-store');
    expect(request.url).toBe(`https://panel.invalid/mount/api/v1/nodes/${node.id}/ring-log?max_entries=20&min_level=warn&since_unix=${Date.now() / 1000 - 300}`);
    expect(current().result).toEqual({ status: 'ready', entries: [line] });
    expect(client.getQueryCache().getAll().map((query) => query.queryKey)).toEqual([ME_QUERY_KEY]);
    vi.advanceTimersByTime(180_000);
    expect(network).toHaveBeenCalledTimes(1);
    viewer.filter(current(), { level: 'error' });
    expect(current().result).toEqual({ status: 'idle' });
    expect(network).toHaveBeenCalledTimes(1);
  });

  it.each([{ level: 'bogus' }, { limit: 0 }, { limit: 1001 }, { minutes: -1 }])('rejects invalid filters %j', async (patch) => {
    viewer.filter(current(), patch);
    await viewer.load(current());
    expect(current().result).toEqual({ status: 'failed', errorKey: 'log.invalid' });
    expect(network).not.toHaveBeenCalled();
  });

  it.each([
    () => snapshot([line], other.id), () => snapshot([{ ...line, timestamp: 'not a timestamp' }]),
    () => snapshot([{ ...line, message: 'a'.repeat(1025) }]), () => snapshot([{ ...line, level: 'invalid' }]),
    () => snapshot(Array(101).fill(line)), () => Response.json({ data: { entries: [] } }),
  ])('rejects malformed or mismatched responses', async (reply) => {
    network.mockResolvedValueOnce(reply());
    await viewer.load(current());
    expect(current().result).toEqual({ status: 'failed', errorKey: 'log.invalid' });
  });

  it.each(['close', 'switch', 'filter', 'unsubscribe'] as const)('rejects a late answer after %s', async (action) => {
    const pending = delayRead();
    const request = await pending.request();
    expect(request.url).toBe(`https://panel.invalid/mount/api/v1/nodes/${node.id}/ring-log?max_entries=100`);
    await viewer.load(current());
    expect(network).toHaveBeenCalledTimes(1);
    if (action === 'close') { viewer.close(); viewer.open(node, actor); }
    if (action === 'switch') viewer.open(other, actor);
    if (action === 'filter') viewer.filter(current(), { level: 'warn' });
    if (action === 'unsubscribe') stop();
    expect(request.signal.aborted).toBe(true);
    pending.reply(snapshot());
    await pending.read;
    if (action === 'unsubscribe') expect(viewer.getSnapshot()).toBeNull();
    else {
      expect(current().result).toEqual({ status: 'idle' });
      expect(current().node).toEqual(action === 'switch' ? other : node);
    }
  });

  it('retires a timed-out answer even if transport ignores cancellation and a retry finishes first', async () => {
    vi.useFakeTimers();
    const pending = delayRead();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(current().result).toEqual({ status: 'failed', errorKey: 'log.timedOut' });
    network.mockResolvedValueOnce(snapshot([]));
    await viewer.load(current());
    pending.reply(snapshot());
    await pending.read;
    expect(current().result).toEqual({ status: 'ready', entries: [] });
  });
});

describe('operator ownership', () => {
  it('requires both an administrator and diag:run', () => {
    expect(ringLogActor({ ...admin, role: 'user' })).toBeNull();
    expect(ringLogActor({ ...admin, scopes: ['nodes.read'] })).toBeNull();
    expect(ringLogActor(null)).toBeNull();
    client.setQueryData(ME_QUERY_KEY, { ...admin, role: 'user' });
    viewer.open(node, actor);
    expect(viewer.getSnapshot()).toBeNull();
    expect(network).not.toHaveBeenCalled();
  });

  it.each([
    { user_id: 'another' }, { tenant_id: 'another' }, { role: 'user' }, { scopes: [] },
  ])('retires in-flight requests on %j, even on immediate return', async (patch) => {
    const pending = delayRead();
    const request = await pending.request();
    client.setQueryData(ME_QUERY_KEY, { ...admin, ...patch });
    client.setQueryData(ME_QUERY_KEY, admin);
    expect(request.signal.aborted).toBe(true);
    pending.reply(snapshot());
    await pending.read;
    expect(viewer.getSnapshot()).toBeNull();
  });

  it('keeps equivalent refreshes but clears records when identity is no longer confirmed', async () => {
    network.mockResolvedValueOnce(snapshot());
    await viewer.load(current());
    client.setQueryData(ME_QUERY_KEY, { ...admin, scopes: [...admin.scopes].reverse() });
    expect(current().result.status).toBe('ready');
    await expect(client.fetchQuery({
      queryKey: ME_QUERY_KEY, queryFn: () => Promise.reject(new Error('fixture')),
    })).rejects.toThrow();
    expect(viewer.getSnapshot()).toBeNull();
  });
});

describe.each(['en', 'zh'] as const)('localized dialog %s', (locale) => {
  it('renders loading, newest first, escaped text, empty state and localized errors', async () => {
    await i18n.changeLanguage(locale);
    const copy = resources[locale].nodes.log;
    expect(render()).toContain(copy.fetch);
    expect(network).not.toHaveBeenCalled();
    const pending = delayRead();
    await pending.request();
    expect(render()).toContain(copy.loading);
    pending.reply(snapshot([line, { ...line, timestamp: '2026-12-12T07:01:00Z', message: 'latest-entry' }]));
    await pending.read;
    const html = render();
    expect(html).toContain(copy.levels.warn);
    expect(html).toContain('&lt;script&gt;fixture&lt;/script&gt;');
    expect(html).not.toContain('<script>');
    expect(html.indexOf('latest-entry')).toBeLessThan(html.indexOf('&lt;script&gt;'));
    network.mockResolvedValueOnce(snapshot([]));
    await viewer.load(current());
    expect(render()).toContain(copy.empty);
    network.mockResolvedValueOnce(Response.json({ code: 'NOT_FOUND', message: 'internal detail' }, { status: 404 }));
    await viewer.load(current());
    expect(render()).toContain(copy.disconnected);
    expect(render()).not.toContain('internal detail');
  });
});
