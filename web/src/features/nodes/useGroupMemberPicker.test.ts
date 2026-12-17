import { QueryClient, QueryObserver } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  acceptGroupMemberPickerPage,
  groupMemberPickerOptions,
  hasNextGroupMemberPickerPage,
  type GroupMemberPickerRead,
} from './useGroupMemberPicker';

type PickerPage = Awaited<ReturnType<ReturnType<typeof groupMemberPickerOptions>['queryFn']>>;

const get = vi.hoisted(() => vi.fn<(url: string, init?: unknown) => Promise<unknown>>());
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get },
}));

const read = (page: number, sequence: number, q = ''): GroupMemberPickerRead => ({ page, q, sequence, ticket: Symbol() });
const choice = (number: number) => ({ id: 'node-' + number, name: 'Node ' + number });
const reply = (page: number, total: number, items: ReturnType<typeof choice>[]) => ({
  data: { data: { page, total, per_page: 200, items } }, response: new Response(),
});
const request = (page: number, q?: string) => [
  '/api/v1/nodes', { params: { query: { page, per_page: 200, ...(q ? { q } : {}) } } },
];

function heldReply() {
  let resolve!: (value: ReturnType<typeof reply>) => void;
  const pending = new Promise<ReturnType<typeof reply>>((done) => { resolve = done; });
  return { pending, resolve };
}

beforeEach(() => { get.mockReset().mockRejectedValue(new Error('Unexpected picker request')); });

describe('one authorized node-picker page per member-editor action', () => {
  it('keeps the old default request and loads the next or searched page only when requested', async () => {
    const client = new QueryClient();
    const first = read(1, 0);
    const next = read(2, 1);
    const searched = read(1, 2, '新+node');
    const initial = groupMemberPickerOptions('group', 'opening', first);
    const second = groupMemberPickerOptions('group', 'opening', next);
    const filtered = groupMemberPickerOptions('group', 'opening', searched);
    const held = heldReply();
    get.mockReturnValueOnce(held.pending)
      .mockResolvedValueOnce(reply(2, 201, [choice(201)]))
      .mockResolvedValueOnce(reply(1, Number.MAX_SAFE_INTEGER + 1, [choice(201)]));
    const stopFirst = new QueryObserver(client, initial).subscribe(() => {});
    stopFirst();
    const stop = new QueryObserver(client, initial).subscribe(() => {});
    try {
      const pending = client.fetchQuery(initial);
      expect(get.mock.calls).toEqual([request(1)]);
      expect(acceptGroupMemberPickerPage(client.getQueryState<PickerPage>(initial.queryKey), first)).toBeUndefined();
      held.resolve(reply(1, 201, Array.from({ length: 200 }, (_, index) => choice(index + 1))));
      const firstPage = await pending;
      expect(firstPage.items).not.toContainEqual(choice(201));
      expect(hasNextGroupMemberPickerPage(firstPage)).toBe(true);
      expect(get.mock.calls).toEqual([request(1)]);

      const nextPage = await client.fetchQuery(second);
      expect(nextPage.items).toEqual([choice(201)]);
      expect(hasNextGroupMemberPickerPage(nextPage)).toBe(false);
      const match = await client.fetchQuery(filtered);
      expect(match.items).toEqual([choice(201)]);
      expect(hasNextGroupMemberPickerPage(match)).toBe(false);
      expect(get.mock.calls).toEqual([request(1), request(2), request(1, '新+node')]);
    } finally {
      held.resolve(reply(1, 0, []));
      stop();
      client.clear();
    }
  });

  it('does not transfer late or mismatched pages into a denied or reopened picker', async () => {
    const client = new QueryClient();
    const previous = read(1, 0);
    const active = read(1, 1, 'denied');
    const nextOpening = read(1, 0);
    const old = groupMemberPickerOptions('group', 'opening', previous);
    const denied = groupMemberPickerOptions('group', 'opening', active);
    const reopened = groupMemberPickerOptions('group', 'reopened', nextOpening);
    const late = heldReply();
    get.mockReturnValueOnce(late.pending).mockResolvedValueOnce({
      response: new Response(null, { status: 403 }), error: { code: 'FORBIDDEN', message: 'synthetic refusal', params: {} },
    }).mockResolvedValueOnce(reply(2, 201, [choice(201)]));
    try {
      const oldPage = client.fetchQuery(old);
      await expect(client.fetchQuery(denied)).rejects.toMatchObject({ status: 403 });
      await expect(client.fetchQuery(reopened)).rejects.toThrow('Unexpected node picker page');
      late.resolve(reply(1, 1, [choice(1)]));
      const previousPage = await oldPage;
      expect(acceptGroupMemberPickerPage(client.getQueryState<PickerPage>(denied.queryKey), active)).toBeUndefined();
      client.setQueryData(reopened.queryKey, previousPage);
      expect(acceptGroupMemberPickerPage(client.getQueryState<PickerPage>(reopened.queryKey), nextOpening)).toBeUndefined();
      expect(get.mock.calls).toEqual([request(1), request(1, 'denied'), request(1)]);
    } finally {
      late.resolve(reply(1, 0, []));
      client.clear();
    }
  });
});
