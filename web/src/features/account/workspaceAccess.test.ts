import { beforeEach, describe, expect, it, vi } from 'vitest';
import { readWorkspaceAccess } from './workspaceAccess';

const get = vi.hoisted(() => vi.fn());
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async load => ({
  ...await load<typeof import('../../api/client')>(), apiClient: { GET: get },
}));

const workspace = '2582bb36-4e71-41d3-9f64-e846d28eabdc';
const item = { id: 'b2cdf43b-7ad4-416d-af99-5c7aa8bc2192', workspace_id: workspace };
const empty = { page: 1, per_page: 1, total: 0, items: [] };
const success = (data: unknown) => ({ data: { data }, response: new Response() });
const fail = (status: number) => ({ error: { code: 'UNKNOWN_ERROR', message: 'internal' }, response: new Response(null, { status }) });

beforeEach(() => { get.mockReset(); });

describe('independent preflight reads for a registration receipt', () => {
  it.each([['grant', 'quota-grants'], ['rule', 'routes']] as const)('checks the exact %s workspace without retaining rows', async (task, resource) => {
    const { signal } = new AbortController();
    get.mockResolvedValueOnce(success(empty));
    expect(await readWorkspaceAccess(task, workspace, signal)).toBe('allowed');
    expect(get.mock.calls).toEqual([['/api/v1/' + resource, { params: { query: { workspace_id: workspace, per_page: 1 } }, signal }]]);
    get.mockResolvedValueOnce(success({ ...empty, total: 2, items: [item] }));
    expect(await readWorkspaceAccess(task, workspace, signal)).toBe('allowed');
  });

  it.each([
    null, {}, { ...empty, page: 2 }, { ...empty, per_page: 200 }, { ...empty, total: -1 },
    { ...empty, total: 1 }, { ...empty, items: [item] }, { ...empty, items: [item, item], total: 2 },
    { ...empty, items: [{ ...item, workspace_id: 'another' }], total: 1 },
    { ...empty, items: [{ workspace_id: workspace }], total: 1 }, { ...empty, items: [null], total: 1 },
  ])('requires a consistent first page %#', async page => {
    get.mockResolvedValueOnce(success(page));
    expect(await readWorkspaceAccess('rule', workspace, new AbortController().signal)).toBe('unavailable');
  });

  it('does not reuse a decision between resources, after a failed read or after cancellation', async () => {
    const controller = new AbortController();
    const read = (task: 'rule' | 'grant') => readWorkspaceAccess(task, workspace, controller.signal);
    get.mockResolvedValueOnce(fail(403)).mockResolvedValueOnce(success(empty));
    expect(await Promise.all([read('grant'), read('rule')])).toEqual(['denied', 'allowed']);
    get.mockResolvedValueOnce(fail(401)).mockResolvedValueOnce(fail(503)).mockRejectedValueOnce(new Error('unavailable'));
    expect(await read('grant')).toBe('expired');
    expect(await read('grant')).toBe('unavailable');
    expect(await read('grant')).toBe('unavailable');
    get.mockResolvedValueOnce(success(empty));
    const pending = read('rule');
    controller.abort();
    expect(await pending).toBe('unavailable');
  });
});
