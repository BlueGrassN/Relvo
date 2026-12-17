import { describe, expect, it, vi } from 'vitest';
import type { NodeRollupRow, RouteRollupRow } from './aggregate';
import { bandwidthSeries, nodeTotals } from './designData';
import { readGauge } from './liveMetrics';

vi.mock('@/app/PanelEvents', () => ({}));

const end = Date.parse('2026-12-31T12:30:00Z');
const time = (minutes: number) => new Date(end - minutes * 60_000).toISOString();
function route(minutes: number, mbps: number, id = 'alpha'): RouteRollupRow {
  return { bucket_type: 'minute', route_id: id, bucket_start: time(minutes), raw_out_bytes: mbps * 7_500_000,
    raw_in_bytes: mbps * 3_750_000, wire_bytes: 42, billed_bytes: 100 };
}
function node(minutes: number, id: string, bytes: number, bucket_type: 'day' | 'hour'): NodeRollupRow {
  return { bucket_type, bucket_start: time(minutes), node_id: id, nic_rx_bytes: bytes, nic_tx_bytes: 0, counted_quota_bytes: 0 };
}

describe('Shared overview data', () => {
  it('sums concurrent routes, averages observed minutes and keeps the directions separate', () => {
    const rows = [route(2, 8), route(1, 4), route(2, 6, 'beta'), route(1, -10), route(1500, 8)];
    for (const skin of ['coast', 'orbit', 'grid']) {
      const series = bandwidthSeries(rows, skin, '24H', end);
      expect(series).toHaveLength(1);
      expect(series[0].down).toBeCloseTo(9);
      expect(series[0].up).toBeCloseTo(4.5);
    }
  });
  it('distinguishes missing slots from zero reports and excludes future readings', () => {
    const series = bandwidthSeries([route(2, 0), route(58, 6), route(-1, 8), route(90, 6)], 'grid', '1H', end);
    expect(series.map(r => r.time)).toEqual([Date.parse(time(58)), Date.parse(time(2))]);
    expect(series[1].down).toBe(0);
  });
  it('uses the previous completed hour and the current month, without carrying forward stale values', () => {
    const totals = nodeTotals([node(30 * 1440, 'a', 7, 'day'), node(31 * 1440, 'a', 5, 'day')],
      [node(90, 'a', 450_000_000, 'hour'), node(30, 'a', 900, 'hour'), node(150, 'b', 800, 'hour')], [], end);
    expect([...totals.traffic]).toEqual([['a', 7]]);
    expect([...totals.hourly]).toEqual([['a', 1]]);
  });
  it('never turns a reset counter, stale sample or incomplete gauge into a positive rate', () => {
    const data = { active_tcp_conns: 40, active_udp_sessions: 2, cpu_pct: 0, nic_rx_bytes_total: 5, nic_tx_bytes_total: 3 };
    const first = readGauge(data, end);
    expect(first?.mbps).toBeNull();
    const next = { ...data, nic_rx_bytes_total: 1_000_005 };
    expect(readGauge(next, end + 1_000, first!)?.mbps).toBe(8);
    expect(readGauge(next, end + 91_000, first!)?.mbps).toBeNull();
    expect(readGauge({ ...data, nic_rx_bytes_total: 0 }, end + 1_000, first!)?.mbps).toBeNull();
    expect(readGauge({ ...data, active_tcp_conns: undefined }, end)).toBeNull();
  });
});
