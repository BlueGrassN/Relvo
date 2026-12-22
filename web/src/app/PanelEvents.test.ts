import { QueryClient, QueryObserver } from '@tanstack/react-query';
import { afterEach, expect, it, vi } from 'vitest';
import { ME_QUERY_KEY, type SessionStatus } from '../features/auth/useSession';
import { bindPanelEvents } from './PanelEvents';

vi.mock('@/api/client', () => vi.importActual('../api/client'));
vi.mock('@/features/auth/useSession', () => vi.importActual('../features/auth/useSession'));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '', apiBasePath: '/api/v1' }) }));

const me = { user_id: 'a', tenant_id: 'b', role: 'user', auth_method: 'cookie-session', scopes: ['one', 'two'] };
const show = (persisted = true) => window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted }));
const hide = () => window.dispatchEvent(new Event('pagehide'));
const dispose: Array<() => void> = [];
afterEach(() => {
  dispose.splice(0).forEach(fn => fn());
  vi.unstubAllGlobals();
});

function setup(status: SessionStatus = 'authenticated', supported = true) {
  const reload = vi.fn();
  vi.stubGlobal('window', Object.assign(new EventTarget(), { location: { reload } }));
  class Stream extends EventTarget {
    onopen?: () => void;
    onerror?: () => void;
    close = vi.fn();
    constructor() { super(); streams.push(this); }
  }
  const streams: Stream[] = [];
  vi.stubGlobal('EventSource', supported ? Stream : undefined);
  const client = new QueryClient();
  const read = vi.fn(async () => me);
  const observer = new QueryObserver(client, {
    queryKey: ME_QUERY_KEY, queryFn: read, initialData: me, staleTime: Infinity, retry: false,
  });
  const unsubscribe = observer.subscribe(() => {});
  client.setQueryData(['rows'], ['stale']);
  const publish = vi.fn();
  const connected = vi.fn();
  const stop = bindPanelEvents(status, client, publish, connected);
  dispose.push(() => { stop?.(); unsubscribe(); client.clear(); });
  return { streams, client, read, publish, connected, reload, stop };
}

it('leaves background tabs live and resyncs once after the restored stream opens', async () => {
  const { streams, read, connected, client, publish, reload } = setup();
  streams[0].onopen?.();
  show(false);
  window.dispatchEvent(new Event('visibilitychange'));
  window.dispatchEvent(new Event('blur'));
  expect(streams).toHaveLength(1);
  expect(streams[0].close).not.toHaveBeenCalled();
  expect(connected).toHaveBeenLastCalledWith(true);
  hide();
  expect(streams[0].close).toHaveBeenCalledOnce();
  expect(connected).toHaveBeenLastCalledWith(false);
  read.mockResolvedValueOnce({ ...me, scopes: [...me.scopes].reverse() });
  show();
  show();
  await vi.waitFor(() => expect(streams).toHaveLength(2));
  expect(reload).not.toHaveBeenCalled();
  expect(read).toHaveBeenCalledOnce();
  expect(client.getQueryState(['rows'])?.isInvalidated).toBe(false);
  streams[0].dispatchEvent(new MessageEvent('resync.required'));
  expect(publish).not.toHaveBeenCalled();
  streams[1].onopen?.();
  streams[1].onopen?.();
  expect(client.getQueryState(['rows'])?.isInvalidated).toBe(true);
  expect(publish).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ type: 'resync.required' }));
  expect(read).toHaveBeenCalledOnce();
  streams[1].dispatchEvent(new MessageEvent('resync.required'));
  expect(read).toHaveBeenCalledTimes(2);
  expect(streams).toHaveLength(2);
});

it('never relies on retained session data after an unsuccessful recheck or logout', async () => {
  const { streams, read, client, stop } = setup();
  read.mockRejectedValueOnce(new Error('session revoked'));
  hide();
  show();
  await vi.waitFor(() => expect(client.getQueryState(ME_QUERY_KEY)?.status).toBe('error'));
  expect(client.getQueryData(ME_QUERY_KEY)).toEqual(me);
  client.setQueryData(ME_QUERY_KEY, me);
  stop?.();
  client.clear();
  show();
  expect(streams).toHaveLength(1);
  expect(streams[0].close).toHaveBeenCalledOnce();
});

it.each(['pagehide', 'unmount'])('ignores late session responses after %s', async transition => {
  const { streams, client, read, stop } = setup();
  let finish!: () => void;
  read.mockReturnValueOnce(new Promise(resolve => { finish = () => resolve(me); }));
  hide();
  show();
  expect(read).toHaveBeenCalledOnce();
  if (transition === 'pagehide') hide();
  else stop?.();
  finish();
  await vi.waitFor(() => expect(client.getQueryState(ME_QUERY_KEY)?.fetchStatus).toBe('idle'));
  expect(streams).toHaveLength(1);
});

it.each([{ user_id: 'other' }, { tenant_id: 'other' }, { scopes: [] }])('discards stale views after a scope change %o', async change => {
  const { streams, read, reload } = setup();
  read.mockResolvedValueOnce({ ...me, ...change });
  hide();
  show();
  await vi.waitFor(() => expect(reload).toHaveBeenCalledOnce());
  expect(streams).toHaveLength(1);
});

it.each([['unauthenticated', true], ['authenticated', false]] as const)('does nothing when status=%s, support=%s', (status, supported) => {
  const { streams, read } = setup(status, supported);
  hide();
  show();
  expect(streams).toHaveLength(0);
  expect(read).not.toHaveBeenCalled();
});
