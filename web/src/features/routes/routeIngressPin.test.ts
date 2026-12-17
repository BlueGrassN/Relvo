import { QueryClient } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY } from '../auth/useSession';
import { createIngressMembershipRead, ingressMembershipActor } from './routeIngressPin';
import { fetchAllGroupMembers, type NodeGroupResponse } from './routesApi';

const get = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>());
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get },
}));

const workspace = '11111111-1111-4111-8111-111111111111';
const g = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const h = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const inG = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const inH = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const member = (group_id: string, node_id: string) => ({ group_id, node_id, weight: 56, priority: 13, is_backup: true });
const groups: NodeGroupResponse[] = [g, h].map<NodeGroupResponse>((id) => ({
  id, name: id, role: 'ingress', billing_direction: 'both', multiplier_mode: 'ingress_only',
  multiplier_bps: 10_000, overhead_factor_bps: 10_000, allow_private_targets: false,
}));
const actor: MeResponse = { user_id: 'fixture-operator', tenant_id: workspace, role: 'super_admin', auth_method: 'cookie', scopes: [] };
const pick = { workspace_id: workspace, ingress_group_id: g, pinned_ingress_node_id: inH };
const url = (id: string) => '/api/v1/node-groups/' + id + '/members';
const reply = (data: unknown) => ({ data: { data }, response: new Response() });

type HeldReply = ReturnType<typeof reply> | { response: Response; error: unknown };

function holdReply() {
  let resolve!: (value: HeldReply) => void;
  const promise = new Promise<HeldReply>((complete) => { resolve = complete; });
  return { promise, resolve };
}

function setup(selected = groups) {
  const client = new QueryClient();
  client.setQueryData(ME_QUERY_KEY, actor);
  const identity = ingressMembershipActor(actor);
  if (!identity) throw new Error('Missing fixture identity');
  const batch = selected.map(({ id }) => id).join(',');
  const key = ['group-members', batch] as const;
  const scope = { actor: identity, workspace, batch };
  const reader = createIngressMembershipRead(client);
  const options = { queryKey: key, queryFn: () => reader.read(selected, key, scope), structuralSharing: false, staleTime: 0 };
  return { client, key, scope, reader, options };
}

beforeEach(() => { get.mockReset().mockRejectedValue(new Error('Unexpected membership request')); });

describe('pinned ingress evidence from the existing member batch', () => {
  it('keeps the shared plain array but does not extend evidence through an equal portal read', async () => {
    const { client, key, scope, reader, options } = setup();
    get.mockImplementation(async (path) => reply(path === url(g) ? [member(g, inG)] : [member(h, inH)]));
    try {
      await client.fetchQuery(options);
      const flat = client.getQueryData(key);
      expect(flat).toEqual([member(g, inG), member(h, inH)]);
      if (!Array.isArray(flat)) throw new Error('Expected the shared member array');
      expect(Object.getOwnPropertySymbols(flat)).toEqual([]);
      expect(reader.excludesPin(key, scope, pick)).toBe(true);
      expect(reader.excludesPin(key, scope, { ...pick, pinned_ingress_node_id: inG.toUpperCase() })).toBe(false);
      expect(reader.excludesPin(key, scope, { ...pick, ingress_group_id: '' })).toBe(false);
      expect(reader.excludesPin(key, { ...scope }, pick)).toBe(false);

      await client.fetchQuery({ queryKey: key, queryFn: () => fetchAllGroupMembers(groups), structuralSharing: true, staleTime: 0 });
      expect(client.getQueryData(key)).toBe(flat);
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      expect(get.mock.calls).toEqual([[url(g), undefined], [url(h), undefined], [url(g), undefined], [url(h), undefined]]);
    } finally {
      client.clear();
    }
  });

  it('can validate a completed group before an unrelated group finishes', async () => {
    const { client, key, scope, reader, options } = setup();
    const other = holdReply();
    const notified = vi.fn();
    const unsubscribe = reader.subscribe(key, notified);
    get.mockImplementation((path) => path === url(g) ? Promise.resolve(reply([member(g, inG)])) : other.promise);
    try {
      const batch = client.fetchQuery(options);
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      await vi.waitFor(() => expect(reader.excludesPin(key, scope, pick)).toBe(true));
      expect(notified).toHaveBeenCalled();
      expect(client.getQueryState(key)).toMatchObject({ fetchStatus: 'fetching', data: undefined });
      expect(reader.excludesPin(key, scope, { ...pick, ingress_group_id: h, pinned_ingress_node_id: inG })).toBe(false);
      expect(reader.excludesPin(key, { ...scope }, pick)).toBe(false);

      other.resolve({
        response: new Response(null, { status: 403 }), error: { code: 'FORBIDDEN', message: 'synthetic refusal', params: {} },
      });
      const partial = await batch;
      expect(partial).toEqual([member(g, inG)]);
      expect(reader.accepted(key, scope, partial)).toBe(false);
      expect(reader.excludesPin(key, scope, pick)).toBe(true);
      expect(get.mock.calls).toEqual([[url(g), undefined], [url(h), undefined]]);
    } finally {
      other.resolve(reply([]));
      unsubscribe();
      client.clear();
    }
  });

  it('does not reuse late evidence from a cancelled or invalidated attempt', async () => {
    const { client, key, scope, reader, options } = setup();
    const late = holdReply();
    const known = holdReply();
    const other = holdReply();
    const unsubscribe = reader.subscribe(key, () => {});
    let ignored: ReturnType<typeof reader.read> | undefined;
    get.mockImplementation((path) => path === url(g) ? late.promise : Promise.resolve(reply([])));
    try {
      const cancelled = client.fetchQuery({
        ...options,
        queryFn: () => {
          ignored = reader.read(groups, key, scope);
          return ignored;
        },
      }).catch((error: unknown) => error);
      await client.cancelQueries({ queryKey: key, exact: true });
      get.mockImplementation((path) => path === url(g) ? known.promise : other.promise);
      const batch = client.fetchQuery(options);
      late.resolve(reply([member(g, inG)]));
      expect(await ignored).toEqual([member(g, inG)]);
      await cancelled;
      expect(reader.excludesPin(key, scope, pick)).toBe(false);

      known.resolve(reply([member(g, inG)]));
      await vi.waitFor(() => expect(reader.excludesPin(key, scope, pick)).toBe(true));
      await client.invalidateQueries({ queryKey: key, exact: true, refetchType: 'none' });
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      other.resolve(reply([member(h, inH)]));
      expect(await batch).toEqual([member(g, inG), member(h, inH)]);
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      expect(get.mock.calls).toEqual([[url(g), undefined], [url(h), undefined], [url(g), undefined], [url(h), undefined]]);
    } finally {
      late.resolve(reply([]));
      known.resolve(reply([]));
      other.resolve(reply([]));
      unsubscribe();
      client.clear();
    }
  });

  it('distinguishes empty success from failed, unrelated and cancelled reads', async () => {
    const { client, key, scope, reader, options } = setup(groups.slice(0, 1));
    let resolve!: (value: ReturnType<typeof reply>) => void;
    const held = new Promise<ReturnType<typeof reply>>((ok) => { resolve = ok; });
    get.mockResolvedValueOnce(reply([])).mockReturnValueOnce(held).mockResolvedValueOnce({
      response: new Response(null, { status: 403 }), error: { code: 'FORBIDDEN', message: 'synthetic refusal', params: {} },
    }).mockResolvedValueOnce(reply([member(h, inH)]));
    try {
      expect(await client.fetchQuery(options)).toEqual([]);
      expect(reader.excludesPin(key, scope, pick)).toBe(true);
      const cancelled = client.fetchQuery(options).catch((error: unknown) => error);
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      await client.cancelQueries({ queryKey: key, exact: true });
      resolve(reply([]));
      await cancelled;
      expect(client.getQueryData(key)).toEqual([]);
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      expect(await client.fetchQuery(options)).toEqual([]);
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      expect(await client.fetchQuery(options)).toEqual([member(h, inH)]);
      expect(reader.excludesPin(key, scope, pick)).toBe(false);
      expect(get).toHaveBeenCalledTimes(4);
    } finally {
      client.clear();
    }
  });
});

describe('operator membership refresh', () => {
  it('starts a separate read after re-entry and ignores late results from the previous operator read', async () => {
    const { client, key, scope, reader } = setup(groups.slice(0, 1));
    const first = [...key, 1] as const;
    const next = [...key, 2] as const;
    const fresh = { ...scope };
    const stale = holdReply();
    get.mockReturnValueOnce(stale.promise).mockResolvedValueOnce(reply([member(g, inG)]));
    const unsubscribe = reader.subscribe(next, () => {});
    try {
      const previous = client.fetchQuery({ queryKey: first, queryFn: () => reader.read(groups.slice(0, 1), first, scope) });
      client.setQueryData(ME_QUERY_KEY, { ...actor });
      const current = await client.fetchQuery({ queryKey: next, queryFn: () => reader.read(groups.slice(0, 1), next, fresh) });
      expect(get).toHaveBeenCalledTimes(2);
      expect(reader.accepted(next, fresh, current)).toBe(true);
      expect(reader.excludesPin(next, fresh, pick)).toBe(true);
      stale.resolve(reply([member(g, inH)]));
      const late = await previous;
      expect(reader.accepted(first, scope, late)).toBe(false);
      expect(reader.accepted(next, fresh, late)).toBe(false);
      expect(reader.accepted(next, fresh, current)).toBe(true);
      expect(reader.excludesPin(next, fresh, pick)).toBe(true);
      client.setQueryData(ME_QUERY_KEY, { ...actor, user_id: 'another-operator' });
      expect(reader.accepted(next, fresh, current)).toBe(false);
      expect(reader.excludesPin(next, fresh, pick)).toBe(false);
    } finally {
      stale.resolve(reply([]));
      unsubscribe();
      client.clear();
    }
  });
});
