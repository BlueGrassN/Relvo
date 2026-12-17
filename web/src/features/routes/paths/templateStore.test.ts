import { beforeEach, expect, it, vi } from 'vitest';
import { ApiClientError } from '../../../api/client';
import { catalogScope } from './catalog';
import { loadTemplates, saveTemplates } from './templateStore';
import type { NamedPath } from './inventory';

vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
const api = vi.hoisted(() => ({ GET: vi.fn(), PUT: vi.fn() }));
vi.mock('../../../api/client', async original => ({
  ...await original<typeof import('../../../api/client')>(), apiClient: api,
}));

const id = (n: number) => 'edadf174-87c2-4459-be11-' + String(n).padStart(12, '0');
const scope = catalogScope(id(1), id(2))!;
const path: NamedPath = {
  name: 'Tokyo', group: id(4), pin: '', legs: [
    { nodeId: id(5), transport: 'tls', automatic: true, endpoint: 'exit.example:443' },
  ],
};
const catalog = { user_id: id(1), workspace_id: id(2), revision: id(3), paths: [path] };
const reply = (data: unknown) => ({ data: { data }, response: new Response() });
const load = () => loadTemplates(scope, new AbortController().signal);
beforeEach(() => vi.resetAllMocks());

it('reads and saves only the expected account and workspace with a confirmed new revision', async () => {
  api.GET.mockResolvedValue(reply(catalog));
  expect(await load()).toEqual(catalog);
  expect(api.GET.mock.calls[0][1].params).toEqual({ path: { workspace_id: id(2) }, query: { expected_user_id: id(1) } });
  api.PUT.mockResolvedValue(reply({ ...catalog, revision: id(6) }));
  expect((await saveTemplates(scope, id(3), [path])).revision).toBe(id(6));
  expect(api.PUT.mock.calls[0][1]).toEqual({
    params: { path: { workspace_id: id(2) } }, body: { expected_user_id: id(1), revision: id(3), paths: [path] },
  });
  for (const bad of [catalog, { ...catalog, revision: id(7), paths: [] }]) {
    api.PUT.mockResolvedValueOnce(reply(bad));
    await expect(saveTemplates(scope, id(3), [path])).rejects.toThrow();
  }
});

it('does not return another account or workspace response or upload unrecognized fields', async () => {
  for (const data of [{ ...catalog, user_id: id(7) }, { ...catalog, workspace_id: id(7) },
    { ...catalog, paths: [{ ...path, secret: 'forbidden' }] }, { ...catalog, revision: '' }]) {
    api.GET.mockResolvedValueOnce(reply(data));
    await expect(load()).rejects.toThrow();
  }
  const extraField = { ...path.legs[0], tunnel_credential: 'forbidden' };
  await expect(saveTemplates(scope, id(3), [{ ...path, legs: [extraField] }])).rejects.toThrow();
  expect(api.PUT).not.toHaveBeenCalled();
});

it('surfaces API failures even when the endpoint is not mounted', async () => {
  for (const [status, error] of [
    [404, { code: 'NOT_FOUND', message: 'Not found', params: {} }],
    [401, {}], [403, {}], [409, {}], [503, {}], [404, {}],
    [404, { code: 'NOT_FOUND', message: 'Not found', params: { kind: 'workspace' } }],
    [404, { code: 'NOT_FOUND', message: 'workspace missing' }],
  ] as const) {
    api.GET.mockResolvedValueOnce({ response: new Response(null, { status }), error });
    await expect(load()).rejects.toBeInstanceOf(ApiClientError);
  }
  api.GET.mockRejectedValueOnce(new Error('offline'));
  await expect(load()).rejects.toBeInstanceOf(ApiClientError);
});
