import { describe, expect, it } from 'vitest';
import type { InterfaceRollup } from './dashboardApi';
import { forwardingSeries, interfaceSeries, interfaceWindow, lastInterval, utcSeries } from './trafficSeries';

const at = Date.parse('2026-06-30T12:21:23Z');
const sample: InterfaceRollup = {
  node_id: 'a', bucket_type: 'hour', bucket_start: '2026-06-30T09:00:00Z',
  rx_bytes: 1024, tx_bytes: 2048, observed_seconds: 3600,
};

describe('traffic comparison', () => {
  it('ends the prior grid at the UTC boundary and advances with the next interval', () => {
    const edge = Date.parse('2026-07-01T00:00:00Z');
    const last = { bucket: '2026-06-30T23:59:00Z', billed: 2 };
    expect(lastInterval('minute', edge)).toBe(lastInterval('minute', edge - 1));
    expect(lastInterval('minute', edge + 1)).toBe(lastInterval('minute', edge) + 1);
    expect(utcSeries([last], 'minute', edge).at(-1)).toEqual(last);
    expect(utcSeries([last], 'minute', edge + 1).at(-2)).toEqual(last);
  });

  it('aligns ingress and system time slots without bridging a gap or inferring billable bytes', () => {
    const rows = [
      { ...sample, bucket_start: '2026-06-30T11:00:00Z', rx_bytes: 0, tx_bytes: 0, observed_seconds: 45 },
      sample,
    ];
    const chart = interfaceSeries(rows, 'a', 'hour', at);
    const routes = utcSeries([{ bucket: '2026-06-30T09:00:00.000Z', wire: 7, billed: 9 }], 'hour', at);
    expect(chart.slots.map(p => Date.parse(p.bucket))).toEqual(routes.map(p => Date.parse(p.bucket)));
    expect(chart.slots).toHaveLength(168);
    expect(chart).toMatchObject({ seconds: 3645, samples: 2, partial: true });
    expect(chart.slots.at(-4)).toEqual({ bucket: sample.bucket_start, interfaceRx: 1024, interfaceTx: 2048, observed: 3600 });
    expect(chart.slots.at(-3)).toEqual({ bucket: '2026-06-30T10:00:00.000Z' });
    expect(chart.slots.at(-2)).toMatchObject({ interfaceRx: 0, interfaceTx: 0, observed: 45 });
    expect(chart.slots.at(-1)?.interfaceRx).toBeUndefined();
  });

  it('shows the UTC month without including day one in the 30-day grid on the 31st', () => {
    const now = Date.parse('2026-07-31T16:00:00Z');
    const first = { ...sample, bucket_type: 'day' as const, bucket_start: '2026-07-01T00:00:00Z' };
    const last = { ...first, bucket_start: '2026-07-31T00:00:00Z' };
    expect(interfaceWindow('day', now).from).toBe('2026-07-01T00:00:00.000Z');
    const day = interfaceSeries([first, last], 'a', 'day', now);
    expect(day.month).toEqual({ rx: 2048, tx: 4096, seconds: 7200 });
    expect(day.slots).toHaveLength(30);
    expect(day.samples).toBe(1);
    expect(day.seconds).toBe(3600);
    const august = Date.parse('2026-08-01T01:00:00Z');
    expect(interfaceSeries([last], 'a', 'day', august).month).toBeNull();
    const zero = { ...last, bucket_start: '2026-08-01T00:00:00Z', rx_bytes: 0, tx_bytes: 0 };
    expect(interfaceSeries([last, zero], 'a', 'day', august).month).toEqual({ rx: 0, tx: 0, seconds: 3600 });
  });

  it.each([
    { node_id: 'another' }, { bucket_type: 'day' as const }, { bucket_start: 'invalid' },
    { bucket_start: '2026-06-30T08:30:00Z' }, { bucket_start: '2026-07-01T00:00:00Z' },
    { rx_bytes: -1 }, { tx_bytes: 0.01 }, { observed_seconds: 0 }, { observed_seconds: 3601 },
  ])('rejects incompatible or impossible samples %j', change => {
    expect(() => interfaceSeries([{ ...sample, ...change }], 'a', 'hour', at)).toThrow();
  });

  it('rejects double counts and distinguishes no observation from measured zero', () => {
    expect(() => interfaceSeries([sample, sample], 'a', 'hour', at)).toThrow();
    const missing = { ...sample, rx_bytes: 0, tx_bytes: 0, observed_seconds: 0 };
    expect(interfaceSeries([missing], 'a', 'hour', at)).toMatchObject({ samples: 0, seconds: 0, slots: [] });
    expect(interfaceSeries([{ ...missing, observed_seconds: 1 }], 'a', 'hour', at).samples).toBe(1);
  });

  it('keeps the exact node billing time and flags a missing interval', () => {
    const row = { billed: null, wire: null, forwardRx: 1, forwardTx: 2, nicCounted: 2 };
    const points = forwardingSeries([
      { ...row, bucket: '2026-06-26T16:00:00Z' }, { ...row, bucket: '2026-06-28T16:00:00Z' },
    ], 'day');
    expect(points[1]).toEqual({ bucket: '2026-06-27T16:00:00.000Z' });
    expect(points[2].nicCounted).toBe(2);
  });
});
