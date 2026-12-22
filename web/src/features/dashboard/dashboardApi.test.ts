import { beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Wire-adapter tests for the dashboard seam (B1/B4 data paths).
 * Same pattern as `features/auth/authApi.test.ts`: boot is a virtual
 * stub (node-env vitest has no `@` alias) and ONLY the `apiClient`
 * singleton is doubled; `unwrapApiData`/`ApiClientError` are the real
 * landed implementations, so envelope/error behavior is production.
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
// @ts-expect-error -- vitest 5 types omit the runtime-supported `{ virtual: true }` option; literal vi.mock call is required for hoisting.
vi.mock('@/lib/boot', () => bootStub, { virtual: true });

interface RecordedCall {
  url: string;
  query?: Record<string, unknown>;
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
  const get = (url: string, init?: { params?: { query?: Record<string, unknown> } }) => {
    const call: RecordedCall = { url, query: init?.params?.query };
    wire.calls.push(call);
    try {
      if (wire.handler === null) throw new Error('wire handler not installed');
      return Promise.resolve(respond(wire.handler(call)));
    } catch (cause) {
      return Promise.reject(cause);
    }
  };
  return { ...actual, apiClient: { GET: get, POST: get } };
});

import {
  MAX_ROLLUP_FANOUT,
  fetchAggregatedRollups,
  fetchNodeInterfaces,
  fetchAllGrants,
  fetchAllPages,
  fetchAllRoutes,
  fetchLinkObservations,
} from './dashboardApi';

function page(items: unknown[], total: number, pageNum: number, perPage: number): StubResult {
  return {
    data: { data: { items, total, page: pageNum, per_page: perPage } },
    status: 200,
  };
}

function errorBody(status = 500, code = 'INTERNAL_ERROR'): StubResult {
  return { error: { code, message: 'server-side English', params: {}, request_id: 'req-1' }, status };
}

const rollupParams = { bucketType: 'day' as const, from: '2026-05-01T00:00:00Z', to: '2026-06-10T00:00:00Z' };

beforeEach(() => {
  wire.calls.length = 0;
  wire.handler = null;
});

it('keeps directed history separate, preserving lost samples and rejecting invalid timelines', async () => {
  const link = {
    from_node_id:'src', to_node_id:'dst', reachable:false, packet_loss_pct:100, latency_ms:null, age_secs:1,
    samples:1, min_ms:15, avg_ms:15, p95_ms:15, max_ms:15, jitter_ms:0, loss_pct:50,
    history:[{age_secs:4,latency_ms:15,packet_loss_pct:0},{age_secs:1,latency_ms:null,packet_loss_pct:100}],
  };
  wire.handler = () => ({ data: { data: [link,{ ...link,to_node_id:'alt', history:[...link.history].reverse() },
    { ...link,age_secs:3600 }] } });
  const rows = await fetchLinkObservations();
  expect(rows).toHaveLength(2);
  expect(rows[0].stats?.history.map(h => h.latency_ms)).toEqual([15, null]);
  expect(rows[0].stats?.loss_pct).toEqual(50);
  expect(rows[1].stats).toBeUndefined();
});

describe('fetchAllPages cap behavior', () => {
  it('stops at maxPages even when total is never reached', async () => {
    wire.handler = (call) => {
      const p = Number(call.query?.page ?? 1);
      return page([{ id: `i${p}a` }, { id: `i${p}b` }], 9999, p, 2);
    };
    const result = await fetchAllPages('/api/v1/nodes', {}, 2, 3);
    expect(result.items).toHaveLength(6);
    expect(result.total).toBe(9999);
    expect(wire.calls).toHaveLength(3);
  });

  it('stops early once items reach total', async () => {
    wire.handler = (call) => {
      const p = Number(call.query?.page ?? 1);
      return page(p === 1 ? [{ id: 'a' }, { id: 'b' }] : [{ id: 'c' }], 3, p, 2);
    };
    const result = await fetchAllPages('/api/v1/nodes', {}, 2, 10);
    expect(result.items).toHaveLength(3);
    expect(wire.calls).toHaveLength(2);
  });
});

describe('fetchAggregatedRollups truncation/failure surfacing (B1)', () => {
  it('counts truncated routes beyond the fan-out bound instead of dropping them silently', async () => {
    wire.handler = (call) =>
      page(
        [
          {
            route_id: 'r',
            bucket_type: 'day',
            bucket_start: '2026-06-10T00:00:00Z',
            raw_in_bytes: 0,
            raw_out_bytes: 0,
            wire_bytes: 9,
            billed_bytes: 10,
          },
        ],
        1,
        Number(call.query?.page ?? 1),
        200,
      );
    const routeIds = Array.from({ length: MAX_ROLLUP_FANOUT + 1 }, (_, i) => `route-${i}`);
    const result = await fetchAggregatedRollups(routeIds, [], rollupParams);
    expect(result.truncatedRoutes).toBe(1);
    expect(result.truncatedNodes).toBe(0);
    expect(result.attemptedRoutes).toBe(MAX_ROLLUP_FANOUT);
    expect(result.attemptedNodes).toBe(0);
    expect(result.failedEntities).toBe(0);
    expect(result.routeRows).toHaveLength(MAX_ROLLUP_FANOUT);
    const routeCalls = wire.calls.filter((c) => c.url.includes('/traffic/routes/'));
    expect(routeCalls).toHaveLength(MAX_ROLLUP_FANOUT);
  });

  it('counts per-entity failures and keeps successful rows', async () => {
    wire.handler = (call) => {
      if (call.url.includes('/traffic/routes/bad/')) return errorBody();
      return page(
        [
          {
            route_id: 'r',
            bucket_type: 'day',
            bucket_start: '2026-06-10T00:00:00Z',
            raw_in_bytes: 0,
            raw_out_bytes: 0,
            wire_bytes: 9,
            billed_bytes: 10,
          },
        ],
        1,
        Number(call.query?.page ?? 1),
        200,
      );
    };
    const result = await fetchAggregatedRollups(['bad', 'good'], [], rollupParams);
    expect(result.failedEntities).toBe(1);
    expect(result.truncatedRoutes).toBe(0);
    expect(result.routeRows).toHaveLength(1);
    expect(result.routeRows[0]?.billed_bytes).toBe(10);
    expect(result.failedRoutes).toBe(1);
    expect(result.failedNodes).toBe(0);
  });

  it('counts a fully failed capped batch using the actual attempted denominator', async () => {
    wire.handler = () => errorBody();
    const routeIds = Array.from({ length: MAX_ROLLUP_FANOUT + 1 }, (_, i) => `route-${i}`);
    const result = await fetchAggregatedRollups(routeIds, [], rollupParams);
    expect(result).toMatchObject({
      routeRows: [], attemptedRoutes: MAX_ROLLUP_FANOUT, failedRoutes: MAX_ROLLUP_FANOUT, truncatedRoutes: 1,
    });
    expect(wire.calls).toHaveLength(MAX_ROLLUP_FANOUT);
  });

  it('separates node 403/FORBIDDEN from other failures and keeps all successful node data', async () => {
    const node = {
      node_id: 'good-node', bucket_type: 'day',
      bucket_start: '2026-06-10T00:00:00Z', nic_rx_bytes: 2, nic_tx_bytes: 3, counted_quota_bytes: 5,
    };
    wire.handler = ({ url }) => {
      if (url.includes('/forbidden/')) return errorBody(403, 'FORBIDDEN');
      if (url.includes('/expired/')) return errorBody(401, 'UNAUTHORIZED');
      if (url.includes('/other-403/')) return errorBody(403);
      if (url.includes('/broken/')) return errorBody();
      return url.includes('/good-node/') ? page([node], 1, 1, 200) : page([], 0, 1, 200);
    };
    const result = await fetchAggregatedRollups(
      ['forbidden', 'broken'], ['forbidden', 'expired', 'other-403', 'broken', 'empty', 'good-node'], rollupParams,
    );
    expect(result).toMatchObject({
      routeRows: [], nodeRows: [node],
      attemptedRoutes: 2, failedRoutes: 2,
      attemptedNodes: 6, failedNodes: 4, forbiddenNodes: 1,
      failedEntities: 6, truncatedRoutes: 0, truncatedNodes: 0,
    });
    expect(wire.calls).toHaveLength(8);
  });
});

describe('workspace scoping (B4)', () => {
  it('fetchAllRoutes/fetchAllGrants pass workspace_id when given', async () => {
    wire.handler = (call) => page([], 0, Number(call.query?.page ?? 1), 200);
    await fetchAllRoutes('ws-1');
    await fetchAllGrants('ws-2');
    expect(wire.calls[0]?.query?.workspace_id).toBe('ws-1');
    expect(wire.calls[1]?.query?.workspace_id).toBe('ws-2');
  });

  it('omits workspace_id for unscoped operator reads', async () => {
    wire.handler = (call) => page([], 0, Number(call.query?.page ?? 1), 200);
    await fetchAllRoutes(null);
    expect(wire.calls[0]?.query?.workspace_id).toBeUndefined();
  });
});

describe('selected-node interface samples', () => {
  it('uses the UTC rollup window, follows pages and does not request other nodes', async () => {
    wire.handler = call => page([{ node_id: 'n' }], 2, Number(call.query?.page), 200);
    const args = { bucketType: 'minute' as const, from: '2026-06-29T00:00:00Z', to: '2026-06-30T00:00:00Z' };
    const rows = await fetchNodeInterfaces('n', args, new AbortController().signal);
    expect(rows).toHaveLength(2);
    expect(wire.calls).toEqual([1, 2].map(number => ({
      url: '/api/v1/traffic/nodes/n/interfaces',
      query: { bucket_type: 'minute', from: args.from, to: args.to, page: number, per_page: 200 },
    })));
  });
  it('does not present an incomplete response as complete coverage', async () => {
    wire.handler = () => page([], 1, 1, 200);
    await expect(fetchNodeInterfaces('n', { bucketType: 'day', from: 'a', to: 'b' }, new AbortController().signal))
      .rejects.toThrow('Incomplete');
  });
});
