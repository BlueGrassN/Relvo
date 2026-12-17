import { QueryClient } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY } from '../auth/useSession';
import { listPolicies } from './routesApi';
import { createGrantPolicyReader, grantPolicyActor } from './useGrantPolicyChoice';
import { quotaPageKey } from './useQuotaPagination';

const get = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>());
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get },
}));

const workspaceId = 'fixture-workspace';
const admin: MeResponse = { user_id: 'admin-a', tenant_id: workspaceId, role: 'admin', auth_method: 'cookie', scopes: ['routes', 'quota'] };
const a = { id: 'fixture-a', name: 'Alpha' };
const b = { id: 'fixture-b', name: 'Beta' };
const reply = (items: (typeof a)[], page = 1) => ({
  data: { data: { items, total: (page - 1) * 50 + items.length, page, per_page: 50 } }, response: new Response(),
});
const request = (page: number) => ['/api/v1/quota-policies', { params: { query: { page, per_page: 50 } } }];
const readCall = request(1);
type PolicyPage = Awaited<ReturnType<typeof listPolicies>>;

function setup() {
  const client = new QueryClient();
  client.setQueryData(ME_QUERY_KEY, admin);
  const reader = createGrantPolicyReader(client);
  const stop = reader.subscribe(() => {});
  const actor = grantPolicyActor(admin);
  if (!actor) throw new Error('Missing fixture admin');
  const scope = { actor, workspaceId, epoch: reader.getActorEpoch() };
  const view = { scope, page: 1, per_page: 50 };
  const options = { queryKey: quotaPageKey('picker', view), staleTime: 0, retry: false } as const;
  return { client, reader, stop, view, options };
}

beforeEach(() => { get.mockReset().mockRejectedValue(new Error('Unexpected quota policy request')); });

describe('actual scoped admin quota policy reads', () => {
  it('refreshes the selection when the available policies change', async () => {
    const { client, reader, stop, view, options } = setup();
    get.mockResolvedValueOnce(reply([])).mockResolvedValueOnce(reply([a, b]));
    try {
      const read = { ...options, queryFn: () => reader.read(view) };
      await client.fetchQuery(read);
      expect(reader.current(view)).toEqual([]);
      await client.fetchQuery(read);
      expect(reader.current(view)).toEqual([a, b]);
    } finally {
      stop();
      client.clear();
    }
  });

  it('certifies a structurally shared admin refresh without certifying the equal portal page', async () => {
    const { client, reader, stop, view, options } = setup();
    get.mockImplementation(async () => reply([a, b]));
    const adminRead = { ...options, queryFn: () => reader.read(view) };
    try {
      expect(reader.current(view)).toBeUndefined();
      await client.fetchQuery(adminRead);
      const plain = client.getQueryData<PolicyPage>(options.queryKey);
      expect(plain).toEqual({ items: [a, b], total: 2, page: 1, per_page: 50 });
      expect(reader.current(view)).toEqual([a, b]);
      expect(reader.current({ ...view, scope: { ...view.scope, workspaceId: 'other' } })).toBeUndefined();
      const verifying = client.fetchQuery({
        queryKey: ME_QUERY_KEY, queryFn: async () => ({ ...admin, scopes: ['quota', 'routes'] }),
      });
      expect(reader.current(view)).toBeUndefined();
      await verifying;
      expect(reader.current(view)).toEqual([a, b]);

      const reloading = client.fetchQuery(adminRead);
      expect(reader.current(view)).toBeUndefined();
      await reloading;
      expect(client.getQueryData(options.queryKey)).toBe(plain);
      expect(reader.current(view)).toEqual([a, b]);

      await client.fetchQuery({ ...options, queryFn: () => listPolicies({ page: 1, per_page: 50 }) });
      expect(client.getQueryData(options.queryKey)).toBe(plain);
      expect(reader.current(view)).toBeUndefined();
      expect(get.mock.calls).toEqual([readCall, readCall, readCall]);
    } finally {
      stop();
      client.clear();
    }
  });

  it('retires a late read across a real identity change and does not promote a denial', async () => {
    const { client, reader, stop, view, options } = setup();
    let resolve!: (value: ReturnType<typeof reply>) => void;
    get.mockReturnValueOnce(new Promise<ReturnType<typeof reply>>((done) => { resolve = done; }))
      .mockResolvedValueOnce(reply([b]))
      .mockResolvedValueOnce({
        response: new Response(null, { status: 403 }), error: { code: 'FORBIDDEN', message: 'synthetic refusal', params: {} },
      });
    try {
      const late = client.fetchQuery({ ...options, queryFn: () => reader.read(view) });
      client.setQueryData(ME_QUERY_KEY, { ...admin, user_id: 'admin-b' });
      client.setQueryData(ME_QUERY_KEY, admin);
      expect(reader.getActorEpoch()).not.toBe(view.scope.epoch);
      resolve(reply([a]));
      await late;
      expect(reader.current(view)).toBeUndefined();

      const next = { ...view, scope: { ...view.scope, epoch: reader.getActorEpoch() } };
      const currentRead = { ...options, queryKey: quotaPageKey('picker', next), queryFn: () => reader.read(next) };
      await client.fetchQuery(currentRead);
      expect(reader.current(next)).toEqual([b]);
      expect(reader.current(view)).toBeUndefined();
      await expect(client.fetchQuery(currentRead)).rejects.toMatchObject({ status: 403 });
      expect(reader.current(next)).toBeUndefined();
      expect(get.mock.calls).toEqual([readCall, readCall, readCall]);
    } finally {
      resolve(reply([]));
      stop();
      client.clear();
    }
  });
});

it('keeps a global policy read separate from any selected workspace', async () => {
  const { client, reader, stop, view, options } = setup();
  const global = { ...view, scope: { ...view.scope, workspaceId: undefined } };
  get.mockResolvedValueOnce(reply([a]));
  try {
    await client.fetchQuery({ ...options, queryKey: quotaPageKey('picker', global), queryFn: () => reader.read(global) });
    expect(reader.current(global)).toEqual([a]);
    expect(reader.current(view)).toBeUndefined();
    expect(get.mock.calls).toEqual([readCall]);
  } finally {
    stop();
    client.clear();
  }
});

describe('paged quota policy choices', () => {
  it('keeps the 201st choice across a late first page, then retires it on invalidation or a manual cache write', async () => {
    const { client, reader, stop, view, options } = setup();
    const tail = { ...view, page: 5 };
    const queryKey = quotaPageKey('picker', tail);
    const read = { ...options, queryKey, queryFn: () => reader.read(tail) };
    let resolve!: (value: ReturnType<typeof reply>) => void;
    const late = new Promise<ReturnType<typeof reply>>((done) => { resolve = done; });
    get.mockReturnValueOnce(late).mockResolvedValue(reply([b], 5));
    try {
      const first = client.fetchQuery({ ...options, queryFn: () => reader.read(view) });
      await client.fetchQuery(read);
      expect(reader.current(tail)).toEqual([b]);
      resolve(reply([a]));
      await first;
      expect(reader.current(view)).toBeUndefined();
      expect(reader.current({ ...tail })).toBeUndefined();
      expect(reader.current(tail)).toEqual([b]);
      client.setQueryData(['quota-policies'], reply([a]).data.data);
      expect(reader.current(tail)).toEqual([b]);
      await client.invalidateQueries({ queryKey: ['quota-policies'] });
      expect(reader.current(tail)).toBeUndefined();
      await client.fetchQuery(read);
      expect(reader.current(tail)).toEqual([b]);
      client.setQueryData(queryKey, reply([b], 5).data.data);
      expect(reader.current(tail)).toBeUndefined();
      expect(get.mock.calls).toEqual([readCall, request(5), request(5)]);
    } finally {
      resolve(reply([]));
      stop();
      client.clear();
    }
  });

  it.each([
    { page: 1 }, { per_page: 51 }, { items: [a, a], total: 202 }, { total: 200 }, { total: -1 },
    { items: [{ id: '', name: 'invalid' }] }, { items: [{ id: 'unnamed' }] },
  ])('never certifies mismatched page data %j', async (override) => {
    const { client, reader, stop, view, options } = setup();
    const tail = { ...view, page: 5 };
    const data = { ...reply([b], 5).data.data, ...override };
    get.mockResolvedValue({ data: { data }, response: new Response() });
    try {
      await client.fetchQuery({ ...options, queryKey: quotaPageKey('picker', tail), queryFn: () => reader.read(tail) });
      expect(reader.current(tail)).toBeUndefined();
    } finally {
      stop();
      client.clear();
    }
  });
});
