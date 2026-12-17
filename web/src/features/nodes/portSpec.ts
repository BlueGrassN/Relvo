/**
 * Port-spec grammar (pure), mirroring the landed backend parser
 * (`crates/relvo-panel-core/src/services/node/ports.rs`): comma
 * items, whitespace around items/`-` ignored, digits only,
 * 1..=65535, `start <= end`, no empty items, 64 KiB / 4096-item
 * budgets, canonical sorted-merged output. `reserved_ports` is a
 * blacklist: effective pool = pool − reserved; an empty pool spec
 * means the backend default 20000–32767.
 */

export type PortRange = { start: number; end: number };

export type PortSpecErrorCode =
  | 'invalidPort'
  | 'outOfRange'
  | 'reversed'
  | 'emptyItem'
  | 'invalidRange'
  | 'tooLarge';

export type PortSpecResult =
  | { ok: true; ranges: PortRange[] }
  | { ok: false; code: PortSpecErrorCode };

export const PORT_SPEC_MAX_BYTES = 64 * 1024;
export const PORT_SPEC_MAX_ITEMS = 4096;
export const MIN_PORT = 1;
export const MAX_PORT = 65535;
/** Backend default pool when `port_pool_spec` is empty (ports.rs). */
export const DEFAULT_PORT_POOL: PortRange = { start: 20_000, end: 32_767 };

function parsePort(text: string): { port: number } | { code: PortSpecErrorCode } {
  const trimmed = text.trim();
  if (trimmed === '' || !/^\d+$/.test(trimmed)) return { code: 'invalidPort' };
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value)) return { code: 'invalidPort' };
  if (value < MIN_PORT || value > MAX_PORT) return { code: 'outOfRange' };
  return { port: value };
}

export function canonicalizeRanges(ranges: readonly PortRange[]): PortRange[] {
  const sorted = ranges
    .filter((r) => r.start <= r.end)
    .sort((a, b) => a.start - b.start || a.end - b.end);
  const out: PortRange[] = [];
  for (const range of sorted) {
    const last = out[out.length - 1];
    if (last && range.start <= last.end + 1) {
      last.end = Math.max(last.end, range.end);
    } else {
      out.push({ ...range });
    }
  }
  return out;
}

export function parsePortSpec(spec: string): PortSpecResult {
  if (new TextEncoder().encode(spec).length > PORT_SPEC_MAX_BYTES) {
    return { ok: false, code: 'tooLarge' };
  }
  if (spec.trim() === '') return { ok: true, ranges: [] };
  const items = spec.split(',');
  if (items.length > PORT_SPEC_MAX_ITEMS) return { ok: false, code: 'tooLarge' };
  const ranges: PortRange[] = [];
  for (const rawItem of items) {
    const item = rawItem.trim();
    if (item === '') return { ok: false, code: 'emptyItem' };
    const parts = item.split('-');
    if (parts.length === 1) {
      const parsed = parsePort(parts[0] ?? '');
      if ('code' in parsed) return { ok: false, code: parsed.code };
      ranges.push({ start: parsed.port, end: parsed.port });
    } else if (parts.length === 2) {
      const first = parsePort(parts[0] ?? '');
      if ('code' in first) return { ok: false, code: first.code };
      const second = parsePort(parts[1] ?? '');
      if ('code' in second) return { ok: false, code: second.code };
      if (first.port > second.port) return { ok: false, code: 'reversed' };
      ranges.push({ start: first.port, end: second.port });
    } else {
      return { ok: false, code: 'invalidRange' };
    }
  }
  return { ok: true, ranges: canonicalizeRanges(ranges) };
}

export function formatPortSpec(ranges: readonly PortRange[]): string {
  return canonicalizeRanges(ranges)
    .map((r) => (r.start === r.end ? `${r.start}` : `${r.start}-${r.end}`))
    .join(',');
}

/** `pool − reserved`, mirroring backend `subtract_ranges`. */
export function subtractRanges(
  pool: readonly PortRange[],
  reserved: readonly PortRange[],
): PortRange[] {
  const reservedCanon = canonicalizeRanges(reserved);
  const out: PortRange[] = [];
  for (const range of canonicalizeRanges(pool)) {
    let cursor = range.start;
    for (const cut of reservedCanon) {
      if (cut.end < cursor || cut.start > range.end) continue;
      if (cut.start > cursor) {
        out.push({ start: cursor, end: Math.min(cut.start - 1, range.end) });
      }
      cursor = Math.max(cursor, cut.end + 1);
      if (cursor > range.end) break;
    }
    if (cursor <= range.end) out.push({ start: cursor, end: range.end });
  }
  return out;
}

/**
 * True when the effective pool (backend default when the pool spec
 * is empty) is empty after reserved subtraction — the backend
 * rejects this with `VALIDATION_FAILED` on `port_pool_spec`.
 */
export function isEffectivePoolEmpty(poolSpec: string, reservedSpec: string): boolean {
  const pool = parsePortSpec(poolSpec);
  const reserved = parsePortSpec(reservedSpec);
  if (!pool.ok || !reserved.ok) return false;
  const effective = pool.ranges.length === 0 ? [DEFAULT_PORT_POOL] : pool.ranges;
  return subtractRanges(effective, reserved.ranges).length === 0;
}

const PORT_ERROR_KEYS: Record<PortSpecErrorCode, string> = {
  invalidPort: 'validation.portInvalidPort',
  outOfRange: 'validation.portOutOfRange',
  reversed: 'validation.portReversed',
  emptyItem: 'validation.portEmptyItem',
  invalidRange: 'validation.portInvalidRange',
  tooLarge: 'validation.portInvalidRange',
};

/** Localized (`nodes` ns) message key for a port-spec parse failure. */
export function portSpecErrorKey(spec: string): string | undefined {
  const parsed = parsePortSpec(spec);
  if (!parsed.ok) return PORT_ERROR_KEYS[parsed.code];
  return undefined;
}

/** Split a one-entry-per-line textarea into trimmed, non-empty lines. */
export function splitLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '');
}
