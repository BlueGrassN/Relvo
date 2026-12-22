import { afterAll, expect, it, vi } from 'vitest';
import { drainNode, resumeNode } from '../features/nodes/api';
import { apiRequest, deleteWithStatus, getWithQuery } from './request';

vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: 'https://panel.invalid' }) }));
const transport = vi.hoisted(() => {
  const send = vi.fn<(request: Request) => Promise<Response>>();
  vi.stubGlobal('fetch', send);
  return send;
});
afterAll(() => vi.unstubAllGlobals());

it('omits empty filters while preserving zero, false and the cancellation signal', async () => {
  const controller = new AbortController();
  transport.mockResolvedValueOnce(Response.json({ data: ['a'] }));
  const filters = { q: '', sort: undefined, offset: 0, active: false };
  await expect(getWithQuery('/items', filters, controller.signal)).resolves.toEqual(['a']);
  const [sent] = transport.mock.lastCall!;
  expect(sent.url).toBe('https://panel.invalid/items?offset=0&active=false');
  controller.abort();
  expect(sent.signal.aborted).toBe(true);
});

it('distinguishes a missing POST body from an empty object', async () => {
  transport.mockResolvedValueOnce(Response.json({})).mockResolvedValueOnce(Response.json({}));
  await drainNode('x/y');
  const [drain] = transport.mock.lastCall!;
  expect(drain.url).toBe('https://panel.invalid/api/v1/nodes/x%2Fy/drain');
  expect(drain.method).toBe('POST');
  expect(await drain.json()).toEqual({});
  await resumeNode('x/y');
  const [resume] = transport.mock.lastCall!;
  expect(resume.method).toBe('POST');
  expect(resume.body).toBeNull();
});

it('preserves the status of a bodyless deletion and the server error metadata', async () => {
  transport.mockResolvedValueOnce(new Response(null, { status: 204 }));
  await expect(deleteWithStatus('/item')).resolves.toMatchObject({ status: 204 });
  expect(transport.mock.lastCall![0].method).toBe('DELETE');
  const error = { code: 'CONFLICT', message: 'stale', request_id: 'r1', details: { field: 'name' } };
  transport.mockResolvedValueOnce(Response.json(error, { status: 409 }));
  await expect(apiRequest('PATCH', '/item', { body: {} })).rejects.toMatchObject({
    status: 409, code: 'CONFLICT', requestId: 'r1', params: error.details,
  });
});
