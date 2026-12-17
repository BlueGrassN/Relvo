import { describe, expect, it } from 'vitest';
import {
  formatPortSpec,
  isEffectivePoolEmpty,
  parsePortSpec,
  portSpecErrorKey,
  subtractRanges,
} from './portSpec';

describe('parsePortSpec (backend grammar mirror)', () => {
  it('parses single ports and ranges, canonicalizes order/merges', () => {
    expect(parsePortSpec('20000-29999')).toEqual({ ok: true, ranges: [{ start: 20000, end: 29999 }] });
    expect(parsePortSpec(' 8443 , 9000-9002,9001 ')).toEqual({
      ok: true,
      ranges: [
        { start: 8443, end: 8443 },
        { start: 9000, end: 9002 },
      ],
    });
    expect(parsePortSpec('')).toEqual({ ok: true, ranges: [] });
  });

  it('rejects reversed, out-of-range, empty items and junk like the backend', () => {
    expect(parsePortSpec('9000-8000')).toEqual({ ok: false, code: 'reversed' });
    expect(parsePortSpec('70000')).toEqual({ ok: false, code: 'outOfRange' });
    expect(parsePortSpec('0')).toEqual({ ok: false, code: 'outOfRange' });
    expect(parsePortSpec('8443,,9000')).toEqual({ ok: false, code: 'emptyItem' });
    expect(parsePortSpec('abc')).toEqual({ ok: false, code: 'invalidPort' });
    expect(parsePortSpec('1-2-3')).toEqual({ ok: false, code: 'invalidRange' });
    expect(parsePortSpec('+80')).toEqual({ ok: false, code: 'invalidPort' });
  });

  it('maps failures to localized validation keys', () => {
    expect(portSpecErrorKey('9000-8000')).toBe('validation.portReversed');
    expect(portSpecErrorKey('70000')).toBe('validation.portOutOfRange');
    expect(portSpecErrorKey('8443')).toBeUndefined();
  });

  it('formats canonically and subtracts reserved ranges', () => {
    expect(formatPortSpec([{ start: 9000, end: 9000 }, { start: 8000, end: 8001 }])).toBe('8000-8001,9000');
    expect(
      subtractRanges([{ start: 8000, end: 8010 }], [{ start: 8003, end: 8005 }]),
    ).toEqual([
      { start: 8000, end: 8002 },
      { start: 8006, end: 8010 },
    ]);
  });

  it('detects an empty effective pool (backend default when spec empty)', () => {
    expect(isEffectivePoolEmpty('8000-8002', '8000-8002')).toBe(true);
    expect(isEffectivePoolEmpty('', '20000-32767')).toBe(true);
    expect(isEffectivePoolEmpty('8000-8002', '8001')).toBe(false);
    expect(isEffectivePoolEmpty('', '')).toBe(false);
  });
});
