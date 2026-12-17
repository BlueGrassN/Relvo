import type { DiagSegment, NodeRollupRow, RouteRollupRow } from './aggregate';
import type { DesignPeriod } from './designModel';

const hour = 3_600_000;
const hours = { '1H': 1, '6H': 6, '24H': 24, '7D': 168 };

// Add all rules within each observed minute/hour before averaging across time.
// A missing interval stays absent. A reported interval with zero traffic is valid.
export function bandwidthSeries(rows: readonly RouteRollupRow[], skin: string, period: DesignPeriod, asOf: number) {
  const span = hours[period] * hour;
  const unit = period === '7D' ? hour : 60_000;
  const step = period === '24H' ? (skin === 'coast' ? 30 : skin === 'orbit' ? 12 : 6) * unit
    : period === '6H' ? 2 * unit : unit;
  const groups = new Map<number, { samples: Set<number>; up: number; down: number }>();
  for (const row of rows) {
    if (row.bucket_type !== (period === '7D' ? 'hour' : 'minute')) continue;
    const time = Date.parse(row.bucket_start);
    if (!(time > asOf - span && time <= asOf) || !validPair(row.raw_in_bytes, row.raw_out_bytes)) continue;
    const slot = Math.floor(time / step) * step;
    const group = groups.get(slot) ?? { samples: new Set<number>(), up: 0, down: 0 };
    group.samples.add(time);
    group.down += row.raw_out_bytes;
    group.up += row.raw_in_bytes;
    groups.set(slot, group);
  }
  return Array.from(groups, ([time, group]) => {
    const factor = 8 / (1000 * unit * group.samples.size);
    return { time, down: group.down * factor, up: group.up * factor };
  }).sort((a, b) => a.time - b.time);
}

export function validPair(a: number, b: number) {
  return Number.isFinite(a) && Number.isFinite(b) && a >= 0 && b >= 0;
}

export function nodeTotals(days: readonly NodeRollupRow[], hours: readonly NodeRollupRow[], segments: readonly DiagSegment[], asOf: number) {
  const traffic = new Map<string, number>();
  const hourly = new Map<string, number>();
  const latency = new Map<string, number>();
  const date = new Date(asOf);
  const start = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1);
  for (const row of days) {
    const t = Date.parse(row.bucket_start);
    if (row.bucket_type === 'day' && t >= start && t <= asOf && validPair(row.nic_rx_bytes, row.nic_tx_bytes)) {
      traffic.set(row.node_id, (traffic.get(row.node_id) ?? 0) + row.nic_rx_bytes + row.nic_tx_bytes);
    }
  }
  for (const row of hours) {
    const age = asOf - Date.parse(row.bucket_start);
    if (row.bucket_type === 'hour' && age >= hour && age < 2 * hour && validPair(row.nic_rx_bytes, row.nic_tx_bytes)) {
      hourly.set(row.node_id, (row.nic_rx_bytes + row.nic_tx_bytes) * 8 / 3_600_000_000);
    }
  }
  for (const segment of segments) {
    if (segment.reachable) latency.set(segment.fromNodeId, segment.latencyMs);
    else latency.delete(segment.fromNodeId);
  }
  return { traffic, hourly, latency };
}
