import { bucketWindow, type BucketType, type ChartPoint } from './aggregate';
import type { InterfaceRollup } from './dashboardApi';

export const series = {
  route: ['billed', 'wire'],
  node: ['forwardRx', 'forwardTx', 'nicCounted'],
  system: ['interfaceRx', 'interfaceTx'],
} as const;

export type SeriesGroup = keyof typeof series;
export type Track = (typeof series)[SeriesGroup][number];
export type Sample = { bucket: string; observed?: number } & Partial<Record<Track, number | null>>;

const span = { minute: 60, hour: 3600, day: 86400 } as const;

/** A query ending exactly on the next boundary still covers the preceding bucket. */
export function lastInterval(bucket: BucketType, asOf: number): number {
  return Math.floor((asOf - 1) / (span[bucket] * 1000));
}

/** On the 31st read one extra day for the UTC calendar month only.
 * The API uses inclusive endpoints while the charts use a right-open interval. */
export function interfaceWindow(bucket: BucketType, asOf: number) {
  const now = new Date(asOf);
  const monthStart = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1);
  const chartStart = Date.parse(bucketWindow(bucket, asOf).from);
  const start = bucket === 'day' ? Math.min(monthStart, chartStart) : chartStart;
  return { start, monthStart, chartStart, from: new Date(start).toISOString(), to: new Date(asOf - 1).toISOString() };
}

/** Both ingress and system counters use UTC. Keep unobserved buckets empty. */
export function utcSeries(rows: readonly Sample[], bucket: BucketType, asOf: number): Sample[] {
  if (!rows.length || !asOf) return [...rows];
  const step = span[bucket] * 1000;
  const from = Date.parse(bucketWindow(bucket, asOf).from);
  const byStart = new Map(rows.map(row => [Date.parse(row.bucket), row]));
  const slots: Sample[] = [];
  for (let time = Math.ceil(from / step) * step; time < asOf; time += step) {
    slots.push(byStart.get(time) ?? { bucket: new Date(time).toISOString() });
  }
  return slots;
}

/** A node's billing day can start on a different UTC date than a rule's day. */
export function forwardingSeries(rows: readonly ChartPoint[], bucket: BucketType): Sample[] {
  const step = span[bucket] * 1000;
  const slots: Sample[] = [];
  let previous: number | undefined;
  for (const row of rows) {
    if (row.nicCounted === null && row.forwardRx === null && row.forwardTx === null) continue;
    const time = Date.parse(row.bucket);
    if (previous !== undefined && time > previous + step) {
      slots.push({ bucket: new Date(previous + step).toISOString() });
    }
    slots.push(row);
    previous = time;
  }
  return slots;
}

/** An interface sample only covers the interval actually observed by the agent.
 * Never infer system traffic from a forwarding counter or extend a partial slot. */
export function interfaceSeries(rows: readonly InterfaceRollup[], node: string, bucket: BucketType, asOf: number) {
  const seen = new Set<number>();
  const points: Sample[] = [];
  const width = span[bucket];
  const { start, monthStart, chartStart } = interfaceWindow(bucket, asOf);
  const month = { rx: 0, tx: 0, seconds: 0 };
  let seconds = 0;
  for (const row of rows) {
    const time = Date.parse(row.bucket_start);
    const observed = row.observed_seconds;
    if (row.node_id !== node || row.bucket_type !== bucket || !Number.isFinite(time)
      || time % (width * 1000) !== 0 || time < start || time >= asOf || seen.has(time)
      || ![row.rx_bytes, row.tx_bytes, observed].every(n => Number.isSafeInteger(n) && n >= 0)
      || observed > width || (!observed && (row.rx_bytes || row.tx_bytes))) {
      throw new Error('Invalid interface sample');
    }
    seen.add(time);
    if (observed === 0) continue;
    if (bucket === 'day' && time >= monthStart) {
      month.rx += row.rx_bytes;
      month.tx += row.tx_bytes;
      month.seconds += observed;
    }
    if (time < chartStart) continue;
    seconds += observed;
    points.push({ bucket: row.bucket_start, interfaceRx: row.rx_bytes, interfaceTx: row.tx_bytes, observed });
  }
  const slots = utcSeries(points, bucket, asOf);
  return { slots, samples: points.length, seconds, partial: seconds < slots.length * width,
    month: month.seconds ? month : null };
}
