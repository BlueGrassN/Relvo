import { QueryClient, QueryObserver } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NodeGroupMemberDto } from './api';
import { groupMembersReadOptions } from './GroupMembersEditor';

const get = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>());
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get },
}));

const group = 'fixture-group';
const url = '/api/v1/node-groups/fixture-group/members';
const first: NodeGroupMemberDto = { group_id: group, node_id: 'one', weight: 12, priority: 4, is_backup: false };
const second: NodeGroupMemberDto = { group_id: group, node_id: 'two', weight: 55, priority: 7, is_backup: true };
const reply = (data: unknown) => ({ data: { data }, response: new Response() });

function opening(id: string) {
  const ticket = Symbol();
  return { ticket, options: groupMembersReadOptions(group, id, ticket) };
}

function deferred() {
  let resolve!: (response: ReturnType<typeof reply>) => void;
  const promise = new Promise<ReturnType<typeof reply>>((done) => { resolve = done; });
  return { promise, resolve };
}

beforeEach(() => {
  get.mockReset().mockRejectedValue(new Error('Unexpected membership request'));
});

describe('membership reads for a replace-all draft', () => {
  it('keeps an in-flight GET across resubscription to the same opening', async () => {
    const client = new QueryClient();
    const request = deferred();
    const read = opening('same-opening');
    get.mockReturnValueOnce(request.promise);
    const stopFirst = new QueryObserver(client, read.options).subscribe(() => {});
    stopFirst();
    const stopSecond = new QueryObserver(client, read.options).subscribe(() => {});
    try {
      const pending = client.fetchQuery(read.options);
      expect(get.mock.calls).toEqual([[url]]);
      request.resolve(reply([first]));
      await expect(pending).resolves.toEqual({ members: [first], ticket: read.ticket });
      expect(get).toHaveBeenCalledTimes(1);
    } finally {
      stopSecond();
      client.clear();
    }
  });

  it('requires a new read on reopening and isolates the old group response', async () => {
    const client = new QueryClient();
    client.setQueryData(['node-groups', group, 'members'], [first]);
    const old = opening('first-opening');
    const current = opening('second-opening');
    const oldTransport = deferred();
    const currentTransport = deferred();
    get.mockReturnValueOnce(oldTransport.promise).mockReturnValueOnce(currentTransport.promise);
    try {
      expect(current.options.queryKey).not.toEqual(old.options.queryKey);
      const oldRead = client.fetchQuery(old.options);
      const currentRead = client.fetchQuery(current.options);
      expect(client.getQueryData(current.options.queryKey)).toBeUndefined();
      currentTransport.resolve(reply([first, second]));
      await expect(currentRead).resolves.toEqual({ members: [first, second], ticket: current.ticket });
      oldTransport.resolve(reply([first]));
      await expect(oldRead).resolves.toEqual({ members: [first], ticket: old.ticket });
      expect(client.getQueryData(current.options.queryKey)).toEqual({ members: [first, second], ticket: current.ticket });
      expect(get.mock.calls).toEqual([[url], [url]]);
    } finally {
      client.clear();
    }
  });

  it('accepts a confirmed empty group, not an error or another group', async () => {
    const client = new QueryClient();
    const empty = opening('empty');
    const denied = opening('denied');
    const unrelated = opening('unrelated');
    get.mockResolvedValueOnce(reply([])).mockResolvedValueOnce({
      response: new Response(null, { status: 403 }),
      error: { code: 'FORBIDDEN', message: 'synthetic refusal', params: {} },
    }).mockResolvedValueOnce(reply([{ ...first, group_id: 'fixture-other-group' }]));
    try {
      await expect(client.fetchQuery(empty.options)).resolves.toEqual({ members: [], ticket: empty.ticket });
      await expect(client.fetchQuery(denied.options)).rejects.toMatchObject({ status: 403 });
      await expect(client.fetchQuery(unrelated.options)).rejects.toThrow();
      expect(client.getQueryData(denied.options.queryKey)).toBeUndefined();
      expect(client.getQueryData(unrelated.options.queryKey)).toBeUndefined();
      expect(get).toHaveBeenCalledTimes(3);
    } finally {
      client.clear();
    }
  });
});
