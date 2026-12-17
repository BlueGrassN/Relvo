import { parseUint } from '../routeValidate';

const BITS_PER_MEGABIT = 1_000_000n;

export const STANDARD_RATES = [1, 5, 10, 20, 50, 100, 200, 500, 1000]
  .map(mbps => String(mbps * 1_000_000));

/** Custom speeds must be positive and exactly representable by the route DTO. */
export function parseMbps(input: string): string | null {
  const text = input.trim();
  if (text.length > 32 || !/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(text)) return null;
  const [whole, decimal = ''] = text.split('.');
  const fraction = decimal.replace(/0+$/, '');
  if (fraction.length > 6) return null;
  const bits = BigInt(whole || '0') * BITS_PER_MEGABIT + BigInt(fraction.padEnd(6, '0'));
  return bits > 0n && bits <= BigInt(Number.MAX_SAFE_INTEGER) ? String(bits) : null;
}

export function mbpsText(value: string): string {
  const rate = parseUint(value);
  if (!rate) return '';
  const bits = BigInt(rate);
  const whole = String(bits / BITS_PER_MEGABIT);
  const decimal = String(bits % BITS_PER_MEGABIT).padStart(6, '0').replace(/0+$/, '');
  return decimal ? whole + '.' + decimal : whole;
}

export function formatRate(value: number | string | undefined | null, unlimitedLabel: string): string {
  if (value == null || parseUint(String(value)) === 0) return unlimitedLabel;
  const text = mbpsText(String(value));
  return text ? text + ' Mbps' : '—';
}

type RateValue = number | string | undefined | null;

// Either direction creates the shared pair of limiters. Explicit zero overrides the default.
export function hasRateLimit(base: RateValue, up: RateValue, down: RateValue): boolean {
  return [up, down].some(value => Number(value == null || String(value).trim() === '' ? base : value) > 0);
}

// Per-direction values are bits/s. Explicit zero overrides even a nonzero default.
export function formatRuleRate(base: RateValue, up: RateValue, down: RateValue, unlimited: string): string {
  const fallback = formatRate(base, unlimited);
  const direction = (value: RateValue) => {
    if (value == null || String(value).trim() === '') return fallback;
    return formatRate(value, unlimited);
  };
  if (up == null && down == null) return fallback;
  return '↑ ' + direction(up) + ' · ↓ ' + direction(down);
}
