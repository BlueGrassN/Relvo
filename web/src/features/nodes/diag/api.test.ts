import { beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Wire-shape tests for the diag adapter seam. Boot is stubbed
 * (virtual `@/lib/boot` — node-env vitest has no `@` alias) and
 * only the `apiClient` singleton is doubled, keeping the REAL
 * unwrap/error mapping (same pattern as `features/status/
 * statusApi.test.ts`).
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
vi.mock('../../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../api/client')>();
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

import { ApiClientError } from '../../../api/client';
import {
  diagApi,
  diagReachabilityPath,
  diagSegmentPath,
  diagThroughputPath,
  type DiagTaskRequestDto,
  type DiagThroughputRequestDto,
  type ReachabilityProbeRequestDto,
} from './api';

function envelope(data: unknown): StubResult {
  return { data: { data, request_id: 'req-test' }, status: 200 };
}
beforeEach(() => {
  wire.calls.length = 0;
});

const NODE = '22222222-2222-4222-8222-222222222222';
const PROBER = '55555555-5555-4555-8555-555555555555';
const SEGMENT_REQ: DiagTaskRequestDto = {
  task_id: '11111111-1111-4111-8111-111111111111',
  rule_id: '33333333-3333-4333-8333-333333333333',
  target_host: 'example.com',
  target_port: 443,
  probe_count: 3,
  timeout_ms: 2000,
  include_hops: true,
};
const THROUGHPUT_REQ: DiagThroughputRequestDto = {
  task_id: '11111111-1111-4111-8111-111111111111',
  target_node_id: NODE,
  endpoint: 'edge.example.com:8443',
  scheme: 'tls',
  duration_secs: 10,
  streams: 1,
  via_endpoint: '',
  server_name: '',
  pinned_spki_sha256: '',
};
const REACH_REQ: ReachabilityProbeRequestDto = {
  probe_id: '44444444-4444-4444-8444-444444444444',
  host: 'example.com',
  port: 443,
  timeout_ms: 2000,
};

describe('diag path builders', () => {
  it('build per-node paths and URI-encode the node id', () => {
    expect(diagSegmentPath(NODE)).toBe(`/api/v1/nodes/${NODE}/diag-segment`);
    expect(diagThroughputPath(NODE)).toBe(`/api/v1/nodes/${NODE}/diag-throughput`);
    expect(diagReachabilityPath(NODE)).toBe(`/api/v1/nodes/${NODE}/diag-reachability`);
    expect(diagSegmentPath('a/b c')).toBe('/api/v1/nodes/a%2Fb%20c/diag-segment');
  });
});

describe('diag wire calls', () => {
  const receipt = {
    task_id: SEGMENT_REQ.task_id, seq: 2, stage_state: 'completed',
    completed: true, throughput_mbps: 0, segments: [], error: null,
  };

  it('rejects receipts without measurements or for a different task', async () => {
    for (const invalid of [{ task_id: receipt.task_id }, { ...receipt, task_id: NODE }]) {
      wire.handler = () => envelope(invalid);
      await expect(diagApi.triggerSegment(NODE, SEGMENT_REQ)).rejects.toThrow('Invalid diagnostic receipt');
    }
  });

  it('sends only signed identifiers for the ingress check and validates both node identities', async () => {
    const body = {rule_id:SEGMENT_REQ.rule_id,task_id:SEGMENT_REQ.task_id};
    const check = () => diagApi.checkListener(NODE, body.rule_id, body.task_id);
    const valid = {node_id:NODE,rule_id:body.rule_id,listening:true,reachable:false,latency_ms:0,checked_from_node_id:PROBER};
    wire.handler = () => envelope(valid);
    await expect(check()).resolves.toEqual(valid);
    expect(wire.calls).toEqual([{method:'POST',url:'/api/v1/nodes/' + NODE + '/diag-listener',init:{body}}]);
    for (const update of [{rule_id:NODE},{node_id:PROBER},{checked_from_node_id:NODE},
      {latency_ms:-1},{reachable:'true'},{listening:null}]) {
      wire.handler = () => envelope({...valid,...update});
      await expect(check()).rejects.toThrow();
    }
  });

  it('triggerSegment POSTs the DTO to /nodes/{id}/diag-segment (node only in path)', async () => {
    wire.handler = () => envelope(receipt);
    await expect(diagApi.triggerSegment(NODE, SEGMENT_REQ)).resolves.toEqual(receipt);
    expect(wire.calls).toEqual([
      { method: 'POST', url: `/api/v1/nodes/${NODE}/diag-segment`, init: { body: SEGMENT_REQ } },
    ]);
    expect(wire.calls[0]?.init?.body).not.toHaveProperty('node_id');
  });

  it('triggerThroughput POSTs to the PROBING node path with target_node_id in the body (prober != target)', async () => {
    wire.handler = () => envelope(receipt);
    await expect(diagApi.triggerThroughput(PROBER, THROUGHPUT_REQ)).resolves.toEqual(receipt);
    expect(wire.calls).toEqual([
      { method: 'POST', url: `/api/v1/nodes/${PROBER}/diag-throughput`, init: { body: THROUGHPUT_REQ } },
    ]);
    // Path node is the prober; body target names a different node.
    expect(wire.calls[0]?.url).not.toContain(THROUGHPUT_REQ.target_node_id);
    expect(wire.calls[0]?.init?.body).toMatchObject({ target_node_id: NODE });
  });

  it('probeReachability POSTs to the landed /nodes/{id}/diag-reachability and unwraps the result', async () => {
    const result = { probe_id: REACH_REQ.probe_id, reachable: true, latency_ms: 12.5, resolved_ip: '93.184.215.14', error_message: '' };
    wire.handler = () => envelope(result);
    await expect(diagApi.probeReachability(NODE, REACH_REQ)).resolves.toEqual(result);
    expect(wire.calls).toEqual([
      { method: 'POST', url: `/api/v1/nodes/${NODE}/diag-reachability`, init: { body: REACH_REQ } },
    ]);
  });

  it('surfaces server failures as typed ApiClientError (no unavailable stub)', async () => {
    wire.handler = () => ({ error: { code: 'FORBIDDEN', message: 'x', params: {}, request_id: 'r-9' }, status: 403 });
    const failure = await diagApi.triggerSegment(NODE, SEGMENT_REQ).catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(ApiClientError);
    expect(failure).toMatchObject({ code: 'FORBIDDEN', status: 403, requestId: 'r-9' });
  });
});
