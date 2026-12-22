import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Wire-shape tests for the status adapter seam + BatchBar pure
 * builders. Boot is stubbed (virtual `@/lib/boot` — node-env vitest
 * has no `@` alias) and only the `apiClient` singleton is doubled,
 * keeping the REAL unwrap/error mapping (same pattern as
 * `features/auth/authApi.test.ts`).
 */
const bootStub = vi.hoisted(() => ({
  getBootConfig: () => ({
    secretBasePath: '',
    apiBasePath: '/api/v1',
    siteTitle: 'Relvo Console',
    defaultLocale: 'zh' as const,
  }),
  normalizeApiBasePath: (value: string) => value,
  resolveBaseHref: (subPath = '') => subPath || '/',
}));
// @ts-expect-error -- vitest 5 types omit the runtime-supported `{ virtual: true }` option.
vi.mock('@/lib/boot', () => bootStub, { virtual: true });

interface RecordedCall {
  method: string;
  url: string;
  init?: { params?: { query?: unknown }; body?: unknown };
}
type StubResult =
  | { data: unknown; error?: undefined; status?: number }
  | { data?: undefined; error: unknown; status: number };
const wire = vi.hoisted(() => ({
  calls: [] as RecordedCall[],
  handler: null as ((call: RecordedCall) => StubResult) | null,
}));
vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  const respond = (result: StubResult) => ({
    data: result.data,
    error: result.error,
    response: new Response(JSON.stringify(result.data ?? result.error ?? {}), {
      status: result.status ?? (result.error ? 500 : 200),
    }),
  });
  const record = (method: string) => (url: string, init?: RecordedCall['init']) => {
    const recorded: RecordedCall = init === undefined ? { method, url } : { method, url, init };
    wire.calls.push(recorded);
    if (wire.handler === null) throw new Error('wire handler not installed');
    return Promise.resolve(respond(wire.handler(recorded)));
  };
  return {
    ...actual,
    apiClient: { GET: record('GET'), POST: record('POST'), PUT: record('PUT'), DELETE: record('DELETE') },
  };
});

import { ApiClientError } from '../../api/client';
import {
  BATCH_OP_STATUS_LABEL_KEYS,
  buildRateLimitParams,
  buildSortOrders,
  copyAddressesText,
  copyText,
  matchesBatchSelection,
  parseTagInput,
  portTableCsv,
  type PortTableRow,
} from '../routes/BatchBar';
import {
  createAnnouncement,
  deleteAnnouncement,
  fetchPublicStatus,
  isStaleStatus,
  listAnnouncements,
  updateAnnouncement,
  STATUS_POLL_INTERVAL_MS,
} from './statusApi';
import { verifyBatchReceipt, type BatchOpsRequest } from './batchReceipt';
import enStatus from '../../locales/en/status.json';
import zhStatus from '../../locales/zh/status.json';

function envelope(data: unknown): StubResult {
  return { data: { data, request_id: 'req-test' }, status: 200 };
}
beforeEach(() => {
  wire.calls.length = 0;
});

const PUBLIC_STATUS = {
  generated_at: '2026-01-01T00:00:00.000Z',
  node_counts: { total: 2, online: 1, offline: 1, drain: 0, paused_quota: 0 },
  route_counts: { total: 3, active: 2, suspended: 1, expired_suspended: 0, quota_exceeded: 0, suspended_extension: 0 },
  sync_counts: { received: 0, bound: 0, total: 4, synced: 3, pending: 1, failed: 0 },
  nodes: [{ name: 'edge-1', status: 'online', updated_at: '2026-01-01T00:00:00.000Z' }],
};

describe('status wire calls', () => {
  it('fetchPublicStatus GETs /api/v1/status-page and unwraps counts', async () => {
    wire.handler = () => envelope(PUBLIC_STATUS);
    await expect(fetchPublicStatus()).resolves.toEqual(PUBLIC_STATUS);
    expect(wire.calls).toEqual([{ method: 'GET', url: '/api/v1/status-page' }]);
  });

  it('listAnnouncements passes pagination query', async () => {
    wire.handler = () => envelope({ items: [], total: 0, page: 1, per_page: 50 });
    await listAnnouncements({ page: 1, per_page: 50 });
    expect(wire.calls).toEqual([
      { method: 'GET', url: '/api/v1/announcements', init: { params: { query: { page: 1, per_page: 50 } } } },
    ]);
  });

  it('createAnnouncement POSTs body (global: no workspace_id)', async () => {
    wire.handler = () => envelope({ id: 'a1' });
    await createAnnouncement({ title: 'T', body: 'B', severity: 'warning', pinned: true });
    expect(wire.calls).toEqual([
      {
        method: 'POST',
        url: '/api/v1/announcements',
        init: { body: { title: 'T', body: 'B', severity: 'warning', pinned: true } },
      },
    ]);
  });

  it('updateAnnouncement PUTs explicit-null expires_at to clear', async () => {
    wire.handler = () => envelope({ id: 'a1' });
    await updateAnnouncement('a1', { expires_at: null });
    expect(wire.calls).toEqual([
      { method: 'PUT', url: '/api/v1/announcements/a1', init: { body: { expires_at: null } } },
    ]);
  });

  it('deleteAnnouncement DELETEs by id; 401 surfaces typed error', async () => {
    wire.handler = () => envelope({});
    await deleteAnnouncement('a1');
    expect(wire.calls).toEqual([{ method: 'DELETE', url: '/api/v1/announcements/a1' }]);
    wire.handler = () => ({ error: { code: 'UNAUTHORIZED', message: 'x', details: {}, request_id: 'r1' }, status: 401 });
    const failure = await fetchPublicStatus().catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(ApiClientError);
    expect(failure).toMatchObject({ code: 'UNAUTHORIZED', status: 401, requestId: 'r1' });
  });
});

describe('isStaleStatus', () => {
  const generated = '2026-01-01T00:00:00.000Z';
  const base = Date.parse(generated);
  it('fresh within two poll intervals, stale beyond', () => {
    expect(isStaleStatus(generated, base + STATUS_POLL_INTERVAL_MS)).toBe(false);
    expect(isStaleStatus(generated, base + STATUS_POLL_INTERVAL_MS * 2)).toBe(false);
    expect(isStaleStatus(generated, base + STATUS_POLL_INTERVAL_MS * 2 + 1)).toBe(true);
  });
  it('stale on unparseable timestamp', () => {
    expect(isStaleStatus('not-a-date', base)).toBe(true);
  });
});

describe('BatchBar pure builders', () => {
  it('matches only the same nonempty batch selection, independent of order', () => {
    const opened = ['route-a', 'route-b'];
    expect(matchesBatchSelection(opened, ['route-b', 'route-a'])).toBe(true);
    expect(matchesBatchSelection(opened, ['route-b', 'route-c'])).toBe(false);
    expect(matchesBatchSelection(opened, ['route-a', 'route-b', 'route-c'])).toBe(false);
    expect(matchesBatchSelection(opened, [])).toBe(false);
    expect(matchesBatchSelection([], [])).toBe(false);
    expect(matchesBatchSelection(null, opened)).toBe(false);
    expect(matchesBatchSelection(opened, ['route-a', 'route-a'])).toBe(false);
    expect(matchesBatchSelection(['route-b', 'route-b'], opened)).toBe(false);
    expect(opened).toEqual(['route-a', 'route-b']);
  });

  it('parseTagInput splits, trims, dedupes; empty clears', () => {
    expect(parseTagInput(' a, b\na,, c ')).toEqual(['a', 'b', 'c']);
    expect(parseTagInput('')).toEqual([]);
    expect(parseTagInput(' , ')).toEqual([]);
  });

  it('buildRateLimitParams encodes unchanged/set/clear', () => {
    expect(buildRateLimitParams({ mode: 'unchanged' }, { mode: 'unchanged' })).toBeNull();
    expect(buildRateLimitParams({ mode: 'set', value: 100 }, { mode: 'unchanged' })).toEqual({ bandwidth_up_bps: 100 });
    expect(buildRateLimitParams({ mode: 'clear' }, { mode: 'set', value: 0 })).toEqual({
      bandwidth_up_bps: null,
      bandwidth_down_bps: 0,
    });
  });

  it('buildSortOrders rejects duplicates and non-integers', () => {
    expect(buildSortOrders([{ route_id: 'a', sort_order: 1 }, { route_id: 'b', sort_order: 2 }])).toEqual([
      { route_id: 'a', sort_order: 1 },
      { route_id: 'b', sort_order: 2 },
    ]);
    expect(buildSortOrders([{ route_id: 'a', sort_order: 1 }, { route_id: 'a', sort_order: 2 }])).toBeNull();
    expect(buildSortOrders([{ route_id: 'a', sort_order: 1.5 }])).toBeNull();
  });

  const rows: PortTableRow[] = [
    { route_id: 'r1', remark: 'web,main', protocol: 'tcp', host: 'edge.example.com', port_start: 8443, port_end: 8443 },
    { route_id: 'r2', remark: '=cmd', protocol: 'udp', host: 'edge.example.com', port_start: 8443, port_end: 8443 },
    { route_id: 'r3', remark: 'v6', protocol: 'tcp', host: '2001:db8::1', port_start: 9000, port_end: 9002 },
  ];

  it('portTableCsv quotes and neutralizes formula cells', () => {
    const csv = portTableCsv(rows);
    expect(csv.startsWith('route_id,remark,protocol,host,port_start,port_end\n')).toBe(true);
    expect(csv).toContain('"web,main"');
    expect(csv).toContain("'=cmd");
    expect(csv).toContain('2001:db8::1,9000,9002');
  });
  it('portTableCsv quotes fields containing CR (server csv_escape parity)', () => {
    const crRows: PortTableRow[] = [{ route_id: 'r9', remark: 'a\rb', protocol: 'tcp', host: 'edge.example.com', port_start: 443, port_end: 443 }];
    expect(portTableCsv(crRows)).toContain('"a\rb"');
  });

  it('copyAddressesText dedupes and brackets IPv6', () => {
    expect(copyAddressesText(rows)).toBe('edge.example.com:8443\n[2001:db8::1]:9000-9002');
  });
});

describe('batch operation receipts', () => {
  const sent = {
    mode: 'best_effort', op: 'set_tags', route_ids: ['route-a', 'route-b', 'route-a'], params: { tags: ['fixture'] },
  } satisfies BatchOpsRequest;
  const first = { index: 0, route_id: 'route-a', ok: true };
  const failed = { index: 1, route_id: 'route-b', ok: false };
  const error = { code: 'FORBIDDEN', message: 'synthetic detail', details: {}, request_id: 'req-fixture' };
  const mixed = { mode: sent.mode, op: sent.op, results: [first, { ...failed, error }] };

  it('validates the submitted IDs in first-seen order, even when response rows are reordered', () => {
    expect(verifyBatchReceipt({ ...mixed, results: [...mixed.results].reverse() }, sent)).toEqual({
      kind: 'verified', ...mixed, succeeded: 1, failed: 1,
    });
    expect(sent.route_ids).toEqual(['route-a', 'route-b', 'route-a']);
  });

  it.each([failed, { ...failed, error: null }])('keeps failures without optional details: %o', (row) => {
    expect(verifyBatchReceipt({ ...mixed, results: [first, row] }, sent)).toEqual({
      kind: 'verified', mode: sent.mode, op: sent.op, results: [first, row], succeeded: 1, failed: 1,
    });
  });

  it('accepts a confirmed atomic success but does not infer rollback from contradictory rows', () => {
    const atomic = { ...sent, mode: 'atomic' } satisfies BatchOpsRequest;
    const allOk = { ...mixed, mode: atomic.mode, results: [first, { ...failed, ok: true }] };
    expect(verifyBatchReceipt(allOk, atomic)).toEqual({ kind: 'verified', ...allOk, succeeded: 2, failed: 0 });
    expect(verifyBatchReceipt({ ...mixed, mode: atomic.mode }, atomic)).toEqual({ kind: 'unknown' });
    expect(verifyBatchReceipt({ ...allOk, results: [] }, { ...atomic, route_ids: [] })).toEqual({ kind: 'unknown' });
  });

  it.each([
    ['empty', { ...mixed, results: [] }],
    ['partial', { ...mixed, results: [first] }],
    ['duplicate index', { ...mixed, results: [first, { ...failed, index: 0 }] }],
    ['mismatched ID', { ...mixed, results: [first, { ...failed, route_id: 'route-a' }] }],
    ['string index', { ...mixed, results: [first, { ...failed, index: '1' }] }],
    ['fractional index', { ...mixed, results: [first, { ...failed, index: 1.5 }] }],
    ['nonboolean success', { ...mixed, results: [first, { ...failed, ok: 'false' }] }],
    ['different mode', { ...mixed, mode: 'atomic' }],
    ['different operation', { ...mixed, op: 'suspend' }],
    ['malformed error', { ...mixed, results: [first, { ...failed, error: { ...error, details: { field: 42 } } }] }],
    ['contradictory success and error', { ...mixed, results: [first, { ...failed, ok: true, error }] }],
  ] as const)('keeps %s receipts unconfirmed', (_name, payload) => {
    expect(verifyBatchReceipt(payload, sent)).toEqual({ kind: 'unknown' });
  });
});

describe('BatchBar copyText + op label keys', () => {
  const byKey = (obj: unknown, path: string) =>
    path.split('.').reduce<unknown>((acc, k) => (acc && typeof acc === 'object' ? (acc as Record<string, unknown>)[k] : undefined), obj);
  afterEach(() => vi.unstubAllGlobals());
  it('rejects empty text', async () => {
    await expect(copyText('')).rejects.toThrow('nothing to copy');
  });
  it('resolves when the Clipboard API succeeds', async () => {
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    await expect(copyText('edge.example.com:8443')).resolves.toBeUndefined();
    expect(writeText).toHaveBeenCalledWith('edge.example.com:8443');
  });
  it('never reports success when clipboard fails and no DOM fallback exists', async () => {
    vi.stubGlobal('navigator', { clipboard: { writeText: vi.fn(async () => { throw new Error('denied'); }) } });
    await expect(copyText('edge.example.com:8443')).rejects.toThrow('clipboard unavailable');
  });
  it('every status-namespace op label key exists in zh and en locales', () => {
    expect(Object.keys(BATCH_OP_STATUS_LABEL_KEYS).sort()).toEqual([
      'replace_target', 'set_rate_limit', 'set_sort_order', 'set_tags', 'switch_egress', 'switch_ingress',
    ]);
    for (const key of [...Object.values(BATCH_OP_STATUS_LABEL_KEYS), 'batch.noAddressesToCopy', 'batch.dismissResults', 'batch.receiptSummary', 'batch.receiptUnknown']) {
      expect(byKey(zhStatus, key), key).toBeTypeOf('string');
      expect(byKey(enStatus, key), key).toBeTypeOf('string');
    }
  });
});
