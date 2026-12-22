import { describe, expect, it } from 'vitest';
import {
  alertsSectionState,
  alignBuckets,
  billingWindowStart,
  bucketWindow,
  buildHeatmap,
  formatBytes,
  mapBounded,
  meltLevel,
  meltPct,
  parseDiagSegments,
  quotaRemaining,
  trafficCardState,
  trafficTotals,
  type RouteRollupRow,
} from './aggregate';

const routeRow = (over: Partial<RouteRollupRow>): RouteRollupRow => ({
  route_id: 'r1',
  bucket_type: 'day',
  bucket_start: '2026-06-10T00:00:00Z',
  raw_in_bytes: 0,
  raw_out_bytes: 0,
  wire_bytes: 0,
  billed_bytes: 0,
  ...over,
});

describe('alignBuckets', () => {
  const nodeRow = (bucketStart: string, counted: number) => ({
    node_id: 'n1',
    bucket_type: 'day' as const,
    bucket_start: bucketStart,
    nic_rx_bytes: 1,
    nic_tx_bytes: 2,
    counted_quota_bytes: counted,
  });

  it('sums per exact bucket_start; missing track is null (gap), never 0', () => {
    const points = alignBuckets(
      [
        routeRow({ bucket_start: '2026-06-10T00:00:00Z', billed_bytes: 10, wire_bytes: 8 }),
        routeRow({ route_id: 'r2', bucket_start: '2026-06-10T00:00:00Z', billed_bytes: 5, wire_bytes: 4 }),
        routeRow({ bucket_start: '2026-06-11T00:00:00Z', billed_bytes: 7, wire_bytes: 6 }),
      ],
      [nodeRow('2026-06-10T00:00:00Z', 20)],
      'day',
    );
    expect(points).toEqual([
      { bucket: '2026-06-10T00:00:00Z', billed: 15, wire: 12, forwardRx: 1, forwardTx: 2, nicCounted: 20 },
      { bucket: '2026-06-11T00:00:00Z', billed: 7, wire: 6, forwardRx: null, forwardTx: null, nicCounted: null },
    ]);
  });

  it('offset node-local day bucket (Shanghai T16:00Z) does NOT pair with UTC route bucket', () => {
    const points = alignBuckets(
      [routeRow({ bucket_start: '2026-06-10T00:00:00Z', billed_bytes: 10, wire_bytes: 8 })],
      [nodeRow('2026-06-09T16:00:00Z', 99)],
      'day',
    );
    expect(points).toEqual([
      { bucket: '2026-06-09T16:00:00Z', billed: null, wire: null, forwardRx: 1, forwardTx: 2, nicCounted: 99 },
      { bucket: '2026-06-10T00:00:00Z', billed: 10, wire: 8, forwardRx: null, forwardTx: null, nicCounted: null },
    ]);
  });

  it('excludes node rows from a different bucket size', () => {
    const points = alignBuckets(
      [routeRow({ bucket_type: 'minute', bucket_start: '2026-06-10T00:00:00Z', billed_bytes: 3 })],
      [nodeRow('2026-06-10T00:00:00Z', 50)],
      'minute',
    );
    expect(points).toEqual([
      { bucket: '2026-06-10T00:00:00Z', billed: 3, wire: 0, forwardRx: null, forwardTx: null, nicCounted: null },
    ]);
    expect(alignBuckets([], [nodeRow('2026-06-10T00:00:00Z', 50)], 'minute')).toEqual([]);
  });

  it('retains per-hop receive, transmit and counted quota as distinct minute totals', () => {
    const bucket = '2026-06-10T00:00:00Z';
    const row = { ...nodeRow(bucket, 3), bucket_type: 'minute' as const };
    expect(alignBuckets([], [row, { ...row, node_id: 'n2', nic_rx_bytes: 0 }], 'minute'))
      .toEqual([{ bucket, billed: null, wire: null, forwardRx: 1, forwardTx: 4, nicCounted: 6 }]);
  });

  it('returns [] for no rows', () => {
    expect(alignBuckets([], [], 'day')).toEqual([]);
  });
});

describe('mapBounded', () => {
  it('never exceeds the in-flight limit and preserves order', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const results = await mapBounded([1, 2, 3, 4, 5, 6, 7, 8], 3, async (n) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight -= 1;
      return n * 2;
    });
    expect(maxInFlight).toBeLessThanOrEqual(3);
    expect(maxInFlight).toBeGreaterThan(1);
    expect(results).toEqual([2, 4, 6, 8, 10, 12, 14, 16]);
  });

  it('handles empty input', async () => {
    await expect(mapBounded([], 10, async (n: number) => n)).resolves.toEqual([]);
  });
});

describe('trafficTotals', () => {
  const now = Date.parse('2026-06-10T12:00:00Z');

  it('counts UTC today separately from the trailing 30d window', () => {
    const totals = trafficTotals(
      [
        routeRow({ bucket_start: '2026-06-10T00:00:00Z', billed_bytes: 100, wire_bytes: 90 }),
        routeRow({ bucket_start: '2026-06-09T00:00:00Z', billed_bytes: 50, wire_bytes: 40 }),
        routeRow({ bucket_start: '2026-04-01T00:00:00Z', billed_bytes: 999, wire_bytes: 999 }),
      ],
      now,
    );
    expect(totals).toEqual({
      todayBilled: 100,
      todayWire: 90,
      last30Billed: 150,
      last30Wire: 130,
    });
  });

  it('ignores unparseable bucket_starts', () => {
    expect(trafficTotals([routeRow({ bucket_start: 'nonsense', billed_bytes: 5 })], now).todayBilled).toBe(0);
  });

  it('excludes future day buckets from the 30d window (upper bound is now)', () => {
    const totals = trafficTotals(
      [routeRow({ bucket_start: '2026-06-11T00:00:00Z', billed_bytes: 500, wire_bytes: 500 })],
      now,
    );
    expect(totals.last30Billed).toBe(0);
    expect(totals.todayBilled).toBe(0);
  });
});

describe('quotaRemaining', () => {
  const NOW = Date.parse('2026-06-10T12:00:00Z');

  it('sums grants and clamps per-grant remaining at 0', () => {
    expect(
      quotaRemaining(
        [
          { id: 'a', workspace_id: 'w', total_bytes: 100, used_bytes: 30 },
          { id: 'b', workspace_id: 'w', total_bytes: 10, used_bytes: 25 },
        ],
        NOW,
      ),
    ).toEqual({ remaining: 70, total: 110, used: 55 });
  });

  it('excludes expired grants (expires_at <= now, boundary inclusive)', () => {
    expect(
      quotaRemaining(
        [
          { id: 'live', workspace_id: 'w', total_bytes: 100, used_bytes: 40, expires_at: '2026-06-11T00:00:00Z' },
          { id: 'past', workspace_id: 'w', total_bytes: 900, used_bytes: 0, expires_at: '2026-06-09T00:00:00Z' },
          { id: 'boundary', workspace_id: 'w', total_bytes: 900, used_bytes: 0, expires_at: '2026-06-10T12:00:00Z' },
          { id: 'noexpiry', workspace_id: 'w', total_bytes: 50, used_bytes: 10 },
        ],
        NOW,
      ),
    ).toEqual({ remaining: 100, total: 150, used: 50 });
  });
});

describe('meltPct / meltLevel', () => {
  it('unlimited (null/0 limit) is null, never 0%', () => {
    expect(meltPct(50, null)).toBeNull();
    expect(meltPct(50, 0)).toBeNull();
    expect(meltPct(50, 200)).toBe(25);
  });

  it('warns at 80, danger at 100 or paused_quota', () => {
    expect(meltLevel(79.9, 'online')).toBe('ok');
    expect(meltLevel(80, 'online')).toBe('warn');
    expect(meltLevel(100, 'online')).toBe('danger');
    expect(meltLevel(null, 'paused_quota')).toBe('danger');
    expect(meltLevel(null, 'online')).toBe('ok');
  });
});

describe('billingWindowStart', () => {
  it('UTC: on/after reset day anchors this month, before anchors last month', () => {
    const now = Date.parse('2026-06-10T12:00:00Z');
    expect(billingWindowStart(now, 1, 'UTC').toISOString()).toBe('2026-06-01T00:00:00.000Z');
    expect(billingWindowStart(now, 15, 'UTC').toISOString()).toBe('2026-05-15T00:00:00.000Z');
    expect(billingWindowStart(now, 10, 'UTC').toISOString()).toBe('2026-06-10T00:00:00.000Z');
  });

  it('clamps reset day 31 to the month last day', () => {
    const now = Date.parse('2026-02-15T00:00:00Z');
    expect(billingWindowStart(now, 31, 'UTC').toISOString()).toBe('2026-01-31T00:00:00.000Z');
  });

  it('non-UTC zones shift the instant (Asia/Shanghai = UTC+8)', () => {
    const now = Date.parse('2026-06-10T12:00:00Z'); // 20:00 in Shanghai, day 10
    expect(billingWindowStart(now, 1, 'Asia/Shanghai').toISOString()).toBe('2026-05-31T16:00:00.000Z');
  });

  it('invalid timezone falls back to UTC', () => {
    const now = Date.parse('2026-06-10T12:00:00Z');
    expect(billingWindowStart(now, 1, 'Not/AZone').toISOString()).toBe('2026-06-01T00:00:00.000Z');
  });
});

describe('bucketWindow', () => {
  it('minute 24h / hour 7d / day 30d', () => {
    const now = Date.parse('2026-06-10T12:00:00Z');
    expect(bucketWindow('minute', now).from).toBe('2026-06-09T12:00:00.000Z');
    expect(bucketWindow('hour', now).from).toBe('2026-06-03T12:00:00.000Z');
    expect(bucketWindow('day', now).from).toBe('2026-05-11T12:00:00.000Z');
    expect(bucketWindow('day', now).to).toBe('2026-06-10T12:00:00.000Z');
  });
});

describe('formatBytes', () => {
  it('formats binary units with locale numbers', () => {
    expect(formatBytes(512, 'en-US')).toBe('512 B');
    expect(formatBytes(1536, 'en-US')).toBe('1.5 KiB');
    expect(formatBytes(2 * 1024 * 1024, 'en-US')).toBe('2 MiB');
    expect(formatBytes(-5, 'en-US')).toBe('0 B');
  });
});

describe('parseDiagSegments', () => {
  const at = '2026-06-10T12:00:00.000Z';

  it('parses a landed-shaped segments array', () => {
    const segs = parseDiagSegments(
      {
        task_id: 't1',
        segments: [
          {
            hop_index: 0,
            from_node_id: 'n1',
            to_label: 'n2',
            latency_ms: 12.5,
            packet_loss_pct: 1,
            reachable: true,
            error_message: '',
          },
          { from_node_id: 'n1', to_label: 'n3', latency_ms: 'bad' },
          null,
        ],
      },
      at,
    );
    expect(segs).toEqual([
      { fromNodeId: 'n1', toLabel: 'n2', latencyMs: 12.5, packetLossPct: 1, reachable: true, at },
    ]);
  });

  it('no segment samples produces an empty list', () => {
    expect(
      parseDiagSegments(
        { task_id: 't1', seq: 3, stage_state: 2, completed: false, throughput_mbps: 0, segments: [], error: null },
        at,
      ),
    ).toEqual([]);
    expect(parseDiagSegments(null, at)).toEqual([]);
    expect(parseDiagSegments('x', at)).toEqual([]);
  });

  it('ignores singular segments and alternate destination keys', () => {
    const segs = parseDiagSegments(
      { segment: { from_node_id: 'n1', to_node_id: 'n2', latency_ms: 3, reachable: false } },
      at,
    );
    expect(segs).toEqual([]);
    expect(parseDiagSegments({ segments: [{
      hop_index: 1, from_node_id: 'n1', to_node_id: 'n2', latency_ms: 3, reachable: false, packet_loss_pct: 0,
    }] }, at)).toEqual([]);
  });
});

describe('buildHeatmap', () => {
  it('latest segment per pair wins; unobserved cells are null', () => {
    const seg = (from: string, to: string, latencyMs: number) => ({
      fromNodeId: from,
      toLabel: to,
      latencyMs,
      packetLossPct: 0,
      reachable: true,
      at: '2026-06-10T12:00:00.000Z',
    });
    const model = buildHeatmap([seg('n1', 'n2', 10), seg('n1', 'n2', 20), seg('n2', 'n1', 5)]);
    expect(model.rows).toEqual(['n1', 'n2']);
    expect(model.cols).toEqual(['n1', 'n2']);
    expect(model.cells[0]![1]?.latencyMs).toBe(20);
    expect(model.cells[0]![0]).toBeNull();
    expect(model.cells[1]![0]?.latencyMs).toBe(5);
  });
});

describe('trafficCardState (B4 residual)', () => {
  const base = { routesIsError: false, routesPending: false, cardsIsPending: false, cardsIsError: false };

  it('routes-list error → error even when cards query settled with routeIds=[] (admin nodes-ok case)', () => {
    expect(trafficCardState({ ...base, routesIsError: true })).toBe('error');
  });

  it('routes-list error → error even when cards query is disabled/pending (portal case)', () => {
    expect(trafficCardState({ ...base, routesIsError: true, cardsIsPending: true })).toBe('error');
  });

  it('cards pending (routes ok) → pending, never 0 B', () => {
    expect(trafficCardState({ ...base, cardsIsPending: true })).toBe('pending');
  });

  it('routes pending → pending even when cards settled with routeIds=[] (NB transient)', () => {
    expect(trafficCardState({ ...base, routesPending: true })).toBe('pending');
    expect(trafficCardState({ ...base, routesPending: true, routesIsError: true })).toBe('error');
  });

  it('cards error → error; settled ok → ready', () => {
    expect(trafficCardState({ ...base, cardsIsError: true })).toBe('error');
    expect(trafficCardState(base)).toBe('ready');
  });
});

describe('alertsSectionState (B4 residual)', () => {
  const base = { routesIsError: false, routesPending: false, nodesIsError: false, nodesPending: false, isAdminView: true };

  it('routes error → error (any view); nodes error → error only in admin view', () => {
    expect(alertsSectionState({ ...base, routesIsError: true })).toBe('error');
    expect(alertsSectionState({ ...base, routesIsError: true, isAdminView: false })).toBe('error');
    expect(alertsSectionState({ ...base, nodesIsError: true })).toBe('error');
    expect(alertsSectionState({ ...base, nodesIsError: true, isAdminView: false })).toBe('ready');
  });

  it('pending sources → pending (empty state only after successful settle)', () => {
    expect(alertsSectionState({ ...base, routesPending: true })).toBe('pending');
    expect(alertsSectionState({ ...base, nodesPending: true })).toBe('pending');
    // Portal: disabled nodes query reports pending but is not an alerts source.
    expect(alertsSectionState({ ...base, nodesPending: true, isAdminView: false })).toBe('ready');
  });

  it('all settled ok → ready', () => {
    expect(alertsSectionState(base)).toBe('ready');
  });
});
