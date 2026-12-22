/**
 * Monthly node quota math (pure). The panel exposes no progress DTO:
 * usage is Σ `counted_quota_bytes` over node rollups inside the
 * current billing window derived from the node's `billing_reset_day`
 * + IANA `billing_timezone` (landed `dto/billing.rs` +
 * `dto/node.rs`), compared against `monthly_traffic_limit_bytes`.
 * The nic_* rollup fields measure forwarded bytes at this hop. The separate
 * system interface samples do not contribute to this quota.
 */

export interface BillingWindow {
  from: Date;
  to: Date;
}

interface ZonedParts {
  year: number;
  month: number; // 1-12
  day: number;
  hour: number;
  minute: number;
  second: number;
}

function zonedParts(instant: Date, timeZone: string): ZonedParts {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(instant);
  const get = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0);
  return {
    year: get('year'),
    month: get('month'),
    day: get('day'),
    hour: get('hour'),
    minute: get('minute'),
    second: get('second'),
  };
}

/** UTC instant of local midnight on `y-m-d` in `timeZone` (iterative offset solve). */
export function zonedMidnightToUtc(timeZone: string, year: number, month: number, day: number): Date {
  const target = Date.UTC(year, month - 1, day);
  let guess = target;
  for (let i = 0; i < 4; i += 1) {
    const parts = zonedParts(new Date(guess), timeZone);
    const asUtc = Date.UTC(
      parts.year,
      parts.month - 1,
      parts.day,
      parts.hour,
      parts.minute,
      parts.second,
    );
    const diff = target - asUtc;
    if (diff === 0) break;
    guess += diff;
  }
  return new Date(guess);
}

function addMonths(year: number, month: number, delta: number): { year: number; month: number } {
  const total = year * 12 + (month - 1) + delta;
  return { year: Math.floor(total / 12), month: (total % 12) + 1 };
}

/**
 * Current billing window `[from, to)` for a reset day (1..=28, backend
 * guaranteed) in an IANA timezone. Invalid timezone falls back to UTC
 * so the UI degrades instead of throwing on corrupt stored values.
 */
export function billingWindow(
  resetDay: number,
  timeZone: string,
  now: Date = new Date(),
): BillingWindow {
  const day = Math.min(28, Math.max(1, Math.trunc(resetDay) || 1));
  let tz = timeZone.trim() === '' ? 'UTC' : timeZone.trim();
  try {
    Intl.DateTimeFormat(undefined, { timeZone: tz });
  } catch {
    tz = 'UTC';
  }
  const local = zonedParts(now, tz);
  const start = local.day >= day
    ? { year: local.year, month: local.month }
    : addMonths(local.year, local.month, -1);
  const next = addMonths(start.year, start.month, 1);
  return {
    from: zonedMidnightToUtc(tz, start.year, start.month, day),
    to: zonedMidnightToUtc(tz, next.year, next.month, day),
  };
}

/** Shape consumed from `GET /traffic/nodes/{id}/rollups` rows. */
export interface NodeRollupRow {
  bucket_start: string;
  nic_rx_bytes: number;
  nic_tx_bytes: number;
  counted_quota_bytes: number;
}

export interface RollupSummary {
  countedBytes: number;
  wireBytes: number;
  rxBytes: number;
  txBytes: number;
}

/** Sum rollups whose bucket starts inside `[from, to)`. */
export function summarizeRollups(
  rows: readonly NodeRollupRow[],
  windowStart: Date,
  windowEnd: Date,
): RollupSummary {
  const fromMs = windowStart.getTime();
  const toMs = windowEnd.getTime();
  let countedBytes = 0;
  let rxBytes = 0;
  let txBytes = 0;
  for (const row of rows) {
    const at = Date.parse(row.bucket_start);
    if (Number.isNaN(at) || at < fromMs || at >= toMs) continue;
    countedBytes += finiteOrZero(row.counted_quota_bytes);
    rxBytes += finiteOrZero(row.nic_rx_bytes);
    txBytes += finiteOrZero(row.nic_tx_bytes);
  }
  return { countedBytes, wireBytes: rxBytes + txBytes, rxBytes, txBytes };
}

function finiteOrZero(value: number): number {
  return Number.isFinite(value) ? value : 0;
}

export interface FuseProgress {
  /** 0..100+ percent of limit; `null` when unlimited. */
  percent: number | null;
  /** Width for the bar, capped at 100. */
  barPercent: number;
  overLimit: boolean;
}

export function fuseProgress(countedBytes: number, limitBytes: number | null | undefined): FuseProgress {
  if (limitBytes === null || limitBytes === undefined) {
    return { percent: null, barPercent: 0, overLimit: false };
  }
  const percent = limitBytes === 0 ? 100 : (countedBytes / limitBytes) * 100;
  return { percent, barPercent: Math.min(100, Math.max(0, percent)), overLimit: countedBytes >= limitBytes };
}

const UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] as const;

export function formatBytes(value: number): string {
  let v = finiteOrZero(value);
  let unit = 0;
  while (Math.abs(v) >= 1024 && unit < UNITS.length - 1) {
    v /= 1024;
    unit += 1;
  }
  const text = unit === 0 ? `${Math.round(v)}` : v.toFixed(1);
  return `${text} ${UNITS[unit]}`;
}
