import { describe, expect, it } from 'vitest';
import {
  buildCreatePayload, buildUpdatePayload, emptyRouteForm, routeFormFromResponse, validateRouteForm,
} from '../routeForm';
import { formatRate, formatRuleRate, mbpsText, parseMbps, STANDARD_RATES } from './rates';

describe('exact rule speeds', () => {
  it('converts decimal megabits to backend bits per second without rounding', () => {
    expect(parseMbps('1')).toBe('1000000');
    expect(parseMbps('.5')).toBe('500000');
    expect(parseMbps('50.25')).toBe('50250000');
    expect(parseMbps('0.000001')).toBe('1');
    expect(formatRate(1, 'Unlimited')).toBe('0.000001 Mbps');
    expect(formatRate('100000000', 'Unlimited')).toBe('100 Mbps');
    expect(formatRate(0, 'Unlimited')).toBe('Unlimited');
    expect(formatRate(undefined, 'Unlimited')).toBe('Unlimited');
    expect(formatRate('', 'Unlimited')).toBe('—');
  });

  it.each(['1', '1999', '250001', '3750321', String(Number.MAX_SAFE_INTEGER), ...STANDARD_RATES])(
    'round-trips %s bit/s without changing the stored value',
    value => expect(parseMbps(mbpsText(value))).toBe(value),
  );

  it.each(['', ' ', '0', '-1', '2.0000001', '2e3', 'NaN', '2,3', '.', '1.2.3', '72057594037.927936'])(
    'rejects %j instead of silently selecting unlimited',
    value => expect(parseMbps(value)).toBeNull(),
  );

  it('resolves direction overrides in bits against a bit-based default', () => {
    expect(formatRuleRate(1_000_000, null, undefined, 'Unlimited')).toBe('1 Mbps');
    expect(formatRuleRate(1_000_000, 0, null, 'Unlimited')).toBe('↑ Unlimited · ↓ 1 Mbps');
    expect(formatRuleRate(1_000_000, '2000000', '0', 'Unlimited')).toBe('↑ 2 Mbps · ↓ Unlimited');
    expect(formatRuleRate(0, 1, 23, 'Unlimited')).toBe('↑ 0.000001 Mbps · ↓ 0.000023 Mbps');
  });

  it('applies and clears a speed while retaining the advanced values and validating invalid drafts', () => {
    const create = buildCreatePayload({ ...emptyRouteForm(), rate_burst_bytes: '300000', rate_max_conns: '20' });
    expect(create.rate_limit).toEqual({ default_rate_bps: 0, burst_bytes: 300000, max_conns: 20 });
    const custom = { ...create.rate_limit, default_rate_bps: 1234567 };
    const edit = routeFormFromResponse({
      ...create, rate_limit: custom, id: 'a', lifecycle_state: 'active', traffic_used_bytes: 0,
    });
    expect(buildCreatePayload(edit).rate_limit).toEqual(custom);
    expect(buildUpdatePayload(edit, edit)).not.toHaveProperty('rate_limit');
    expect(buildUpdatePayload({ ...edit, default_rate_bps: '0' }, edit).rate_limit).toEqual(create.rate_limit);
    expect(validateRouteForm({ ...edit, default_rate_bps: '' }, 'admin')).toHaveProperty('default_rate_bps');
  });
});
