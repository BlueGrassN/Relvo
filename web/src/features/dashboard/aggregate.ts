/**
 * Pure dashboard logic (unit-tested, no DOM/network): rollup
 * alignment/sums, quota remaining, monthly-melt percentages and
 * billing windows, byte formatting, and defensive parsing of
 * `diag.progress` segment payloads into the RTT heatmap model.
 *
 * Contract sources (landed): `crates/relvo-panel-core/src/dto/billing.rs`
 * (`TrafficRollupResponse`, `NodeTrafficRollupResponse`,
 * `NodeTrafficRollupResponse.counted_quota_bytes`), `dto/diag.rs`
 * (`DiagSegmentResultDto`, `DiagProgressEventDto.segments`),
 * `dto/quota.rs` (`QuotaGrantResponse`), `dto/node.rs`
 * (`NodeResponse.billing_reset_day/billing_timezone`).
 *
 * Timezone rule (scout §e.3): `bucket_start` values are UTC RFC3339
 * and are NEVER re-bucketed in browser time — alignment is by the
 * exact `bucket_start` string the server returned. Only monthly
 * node windows use each node's own `billing_timezone`.
 */

export type BucketType = 'minute' | 'hour' | 'day';

export interface RouteRollupRow {
  route_id: string;
  bucket_type: BucketType;
  bucket_start: string;
  raw_in_bytes: number;
  raw_out_bytes: number;
  wire_bytes: number;
  billed_bytes: number;
}

export interface NodeRollupRow {
  node_id: string;
  bucket_type: BucketType;
  bucket_start: string;
  nic_rx_bytes: number;
  nic_tx_bytes: number;
  counted_quota_bytes: number;
}

export interface QuotaGrantRow {
  id: string;
  workspace_id: string;
  total_bytes: number;
  used_bytes: number;
  reset_at?: string | null;
  expires_at?: string | null;
}

export interface ChartPoint {
  /** Server `bucket_start` verbatim (UTC RFC3339). `null` = that track has no bucket here (gap, never a fabricated 0). */
  bucket: string;
  billed: number | null;
  wire: number | null;
  nicCounted: number | null;
}

/** Node rollups exist only for hour/day buckets (server `billing/build.rs` node loop); minute view has no NIC track. */
export function hasNicSeries(bucket: BucketType): boolean {
  return bucket !== 'minute';
}

/**
 * Build the shared-time-axis chart series WITHOUT merging the two
 * server bucket grids into fabricated same-period pairs:
 * - route rollups bucket in UTC (`utc_bucket_start`),
 * - node rollups bucket in each node's `billing_timezone`
 *   (`local_bucket_start`, hour/day only).
 * A Shanghai node's day bucket starts `…T16:00:00Z` the prior UTC
 * day while route day buckets start `T00:00:00Z` — exact-string
 * union therefore yields disjoint points, and the missing track is
 * `null` (chart gap via recharts `connectNulls=false`), never 0.
 * In minute view the NIC series is suppressed entirely.
 * Order is chronological by bucket string (RFC3339 UTC sorts
 * lexicographically).
 */
export function alignBuckets(
  routeRows: readonly RouteRollupRow[],
  nodeRows: readonly NodeRollupRow[],
  bucket: BucketType,
): ChartPoint[] {
  const byBucket = new Map<string, ChartPoint>();
  const at = (bucketStart: string): ChartPoint => {
    let point = byBucket.get(bucketStart);
    if (!point) {
      point = { bucket: bucketStart, billed: null, wire: null, nicCounted: null };
      byBucket.set(bucketStart, point);
    }
    return point;
  };
  for (const row of routeRows) {
    const point = at(row.bucket_start);
    point.billed = (point.billed ?? 0) + row.billed_bytes;
    point.wire = (point.wire ?? 0) + row.wire_bytes;
  }
  if (hasNicSeries(bucket)) {
    for (const row of nodeRows) {
      const point = at(row.bucket_start);
      point.nicCounted = (point.nicCounted ?? 0) + row.counted_quota_bytes;
    }
  }
  return [...byBucket.values()].sort((a, b) => a.bucket.localeCompare(b.bucket));
}

/**
 * Map `fn` over `items` with at most `limit` invocations in flight
 * (bounded fan-out: dashboard rollup fetching must not open hundreds
 * of concurrent DB-backed requests). Results preserve input order.
 */
export async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array<R>(items.length);
  const width = Math.max(1, Math.min(limit, items.length || 1));
  let next = 0;
  const workers = Array.from({ length: width }, async () => {
    while (next < items.length) {
      const index = next;
      next += 1;
      results[index] = await fn(items[index]!, index);
    }
  });
  await Promise.all(workers);
  return results;
}

export interface TrafficTotals {
  todayBilled: number;
  todayWire: number;
  last30Billed: number;
  last30Wire: number;
}

type TrafficWindowRows = readonly Pick<RouteRollupRow, 'bucket_start' | 'billed_bytes' | 'wire_bytes'>[];

const DAY_MS = 86_400_000;

/**
 * Today = day-buckets whose UTC date equals `now`'s UTC date;
 * last-30d = day-buckets starting within the trailing 30 days.
 * Client calendar math is used only to select server day buckets,
 * never to re-cut them. Presence is tracked independently of byte
 * sums: an observed zero and a window with no samples are different.
 */
export function trafficWindows(routeRows: TrafficWindowRows, nowMs: number) {
  const now = new Date(nowMs);
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const windowStart = nowMs - 30 * DAY_MS;
  const totals: TrafficTotals = { todayBilled: 0, todayWire: 0, last30Billed: 0, last30Wire: 0 };
  let hasTodaySample = false;
  let hasLast30Sample = false;
  for (const row of routeRows) {
    const start = Date.parse(row.bucket_start);
    if (Number.isNaN(start)) continue;
    if (start >= todayUtc && start < todayUtc + DAY_MS) {
      hasTodaySample = true;
      totals.todayBilled += row.billed_bytes;
      totals.todayWire += row.wire_bytes;
    }
    if (start >= windowStart && start <= nowMs) {
      hasLast30Sample = true;
      totals.last30Billed += row.billed_bytes;
      totals.last30Wire += row.wire_bytes;
    }
  }
  return { totals, hasTodaySample, hasLast30Sample };
}

export function trafficTotals(routeRows: TrafficWindowRows, nowMs: number): TrafficTotals {
  return trafficWindows(routeRows, nowMs).totals;
}

export type TrafficCardState = 'ready' | 'error' | 'pending';

/**
 * Traffic-card gating (pure, tested — DashboardPage consumes it).
 * `fetchAggregatedRollups` never rejects (per-entity failures are
 * counted, not thrown), so `cardsIsError` alone is unreachable when the ROUTES list fails:
 * portal routes-error leaves the cards query disabled/pending, and admin routes-error +
 * nodes-ok lets it "succeed" with `routeIds=[]` — both would fabricate `0 B` totals.
 * Hence: routes-list error → `error` (render `—` + error sublabel, never 0 B);
 * routes or cards pending → `pending` (render `…`); cards error → `error`.
 * Only `ready` renders summed byte values.
 */
export function trafficCardState(input: {
  routesIsError: boolean;
  routesPending: boolean;
  cardsIsPending: boolean;
  cardsIsError: boolean;
}): TrafficCardState {
  if (input.routesIsError || input.cardsIsError) return 'error';
  if (input.routesPending || input.cardsIsPending) return 'pending';
  return 'ready';
}

export type AlertsSectionState = 'ready' | 'error' | 'pending';

/**
 * Alerts-section gating (pure, tested). The empty state ("no active
 * alerts") is only honest once the source lists settled
 * successfully: routes error (any view) or nodes error (admin view,
 * where the nodes list feeds paused-quota alerts) → `error`;
 * either source still pending → `pending`; otherwise `ready`.
 */
export function alertsSectionState(input: {
  routesIsError: boolean;
  routesPending: boolean;
  nodesIsError: boolean;
  nodesPending: boolean;
  isAdminView: boolean;
}): AlertsSectionState {
  if (input.routesIsError || (input.isAdminView && input.nodesIsError)) return 'error';
  if (input.routesPending || (input.isAdminView && input.nodesPending)) return 'pending';
  return 'ready';
}

export interface QuotaRemaining {
  remaining: number;
  total: number;
  used: number;
}

/**
 * Sum grants as returned, EXCLUDING expired grants
 * (`expires_at <= nowMs` — an expired plan contributes no remaining
 * quota). Callers workspace-scope the list first (see DashboardPage);
 * per-grant remaining clamps at 0 (never negative). Grants whose
 * `expires_at` is present but unparseable are kept (never silently
 * dropped on a malformed string).
 */
export function quotaRemaining(
  grants: readonly QuotaGrantRow[],
  nowMs: number,
): QuotaRemaining {
  let remaining = 0;
  let total = 0;
  let used = 0;
  for (const grant of grants) {
    if (grant.expires_at) {
      const expiry = Date.parse(grant.expires_at);
      if (!Number.isNaN(expiry) && expiry <= nowMs) continue;
    }
    total += grant.total_bytes;
    used += grant.used_bytes;
    remaining += Math.max(0, grant.total_bytes - grant.used_bytes);
  }
  return { remaining, total, used };
}

/** Melt percentage, or null when unlimited (no limit must never render as 0%). */
export function meltPct(used: number, limit: number | null | undefined): number | null {
  if (limit === null || limit === undefined || limit <= 0) return null;
  return (used / limit) * 100;
}

export type MeltLevel = 'ok' | 'warn' | 'danger';

/** warn at ≥80%; danger at ≥100% or server `paused_quota` status. */
export function meltLevel(pct: number | null, nodeStatus: string): MeltLevel {
  if (nodeStatus === 'paused_quota' || (pct !== null && pct >= 100)) return 'danger';
  if (pct !== null && pct >= 80) return 'warn';
  return 'ok';
}

interface ZonedParts {
  year: number;
  month: number; // 1-based
  day: number;
}

function zonedParts(date: Date, timeZone: string): ZonedParts {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(date);
  const get = (type: string): number => Number(parts.find((p) => p.type === type)?.value);
  return { year: get('year'), month: get('month'), day: get('day') };
}
/** UTC instant of local midnight `year-month-day` in `timeZone` (offset iteration, DST-safe). */
function zonedMidnightUtc(year: number, month: number, day: number, timeZone: string): Date {
  const wallAsUtc = Date.UTC(year, month - 1, day);
  const offsetAt = (instantMs: number): number => {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    }).formatToParts(new Date(instantMs));
    const get = (type: string): number => Number(parts.find((p) => p.type === type)?.value);
    const wall = Date.UTC(get('year'), get('month') - 1, get('day'), get('hour') % 24, get('minute'), get('second'));
    return wall - instantMs;
  };
  let instant = wallAsUtc - offsetAt(wallAsUtc);
  instant = wallAsUtc - offsetAt(instant);
  return new Date(instant);
}

/**
 * Most recent billing-reset instant for a node: local midnight of
 * `resetDay` (clamped to the month's last day) in `[year-month]` of
 * `now` in the node's timezone; previous month when today's local
 * day precedes the reset day. Invalid timezone falls back to UTC.
 */
export function billingWindowStart(nowMs: number, resetDay: number, timeZone: string): Date {
  const tz = isValidTimeZone(timeZone) ? timeZone : 'UTC';
  const now = zonedParts(new Date(nowMs), tz);
  const clampDay = (year: number, month1: number): number => {
    const daysInMonth = new Date(Date.UTC(year, month1, 0)).getUTCDate();
    return Math.min(Math.max(1, resetDay), daysInMonth);
  };
  if (now.day >= clampDay(now.year, now.month)) {
    return zonedMidnightUtc(now.year, now.month, clampDay(now.year, now.month), tz);
  }
  const prev = new Date(Date.UTC(now.year, now.month - 2, 1));
  const y = prev.getUTCFullYear();
  const m = prev.getUTCMonth() + 1;
  return zonedMidnightUtc(y, m, clampDay(y, m), tz);
}

function isValidTimeZone(timeZone: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone });
    return true;
  } catch {
    return false;
  }
}

/** Query window for a chart bucket: minute → 24h, hour → 7d, day → 30d. */
export function bucketWindow(
  bucket: BucketType,
  nowMs: number,
): { from: string; to: string } {
  const span = bucket === 'minute' ? DAY_MS : bucket === 'hour' ? 7 * DAY_MS : 30 * DAY_MS;
  return { from: new Date(nowMs - span).toISOString(), to: new Date(nowMs).toISOString() };
}

/** Human byte size with locale-formatted mantissa (binary units). */
export function formatBytes(bytes: number, locale: string): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] as const;
  let value = Math.max(0, bytes);
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const formatted = new Intl.NumberFormat(locale, {
    maximumFractionDigits: value >= 100 || unit === 0 ? 0 : 2,
  }).format(value);
  return `${formatted} ${units[unit]}`;
}

/** Diag-segment parsing + heatmap model (split out; re-exported for existing imports). */
export {
  buildHeatmap,
  latencyIntensity,
  parseDiagSegments,
  type DiagSegment,
  type HeatmapModel,
} from './diagSegments';
