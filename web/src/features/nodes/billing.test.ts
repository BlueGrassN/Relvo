import { describe, expect, it } from 'vitest';
import {
  billingWindow,
  formatBytes,
  fuseProgress,
  summarizeRollups,
  zonedMidnightToUtc,
} from './billing';

describe('billingWindow (reset-day + IANA timezone)', () => {
  it('UTC: window starts on reset day this month', () => {
    const w = billingWindow(1, 'UTC', new Date('2026-06-15T12:00:00Z'));
    expect(w.from.toISOString()).toBe('2026-06-01T00:00:00.000Z');
    expect(w.to.toISOString()).toBe('2026-07-01T00:00:00.000Z');
  });

  it('UTC: before reset day uses previous month window', () => {
    const w = billingWindow(15, 'UTC', new Date('2026-06-10T12:00:00Z'));
    expect(w.from.toISOString()).toBe('2026-05-15T00:00:00.000Z');
    expect(w.to.toISOString()).toBe('2026-06-15T00:00:00.000Z');
  });

  it('Asia/Shanghai (UTC+8): local midnight maps back 8h', () => {
    const w = billingWindow(1, 'Asia/Shanghai', new Date('2026-06-15T12:00:00Z'));
    expect(w.from.toISOString()).toBe('2026-05-31T16:00:00.000Z');
    expect(w.to.toISOString()).toBe('2026-06-30T16:00:00.000Z');
  });

  it('zonedMidnightToUtc handles a negative-offset zone', () => {
    // 2026-01-15 midnight in America/New_York (EST, UTC-5) = 05:00Z.
    expect(zonedMidnightToUtc('America/New_York', 2026, 1, 15).toISOString()).toBe(
      '2026-01-15T05:00:00.000Z',
    );
  });

  it('invalid timezone falls back to UTC instead of throwing', () => {
    const w = billingWindow(1, 'Not/AZone', new Date('2026-06-15T12:00:00Z'));
    expect(w.from.toISOString()).toBe('2026-06-01T00:00:00.000Z');
  });
});

describe('summarizeRollups + fuseProgress', () => {
  const rows = [
    { bucket_start: '2026-06-01T00:00:00.000Z', nic_rx_bytes: 100, nic_tx_bytes: 50, counted_quota_bytes: 50 },
    { bucket_start: '2026-06-02T00:00:00.000Z', nic_rx_bytes: 200, nic_tx_bytes: 200, counted_quota_bytes: 200 },
    { bucket_start: '2026-07-01T00:00:00.000Z', nic_rx_bytes: 999, nic_tx_bytes: 999, counted_quota_bytes: 999 },
    { bucket_start: 'not-a-date', nic_rx_bytes: 1, nic_tx_bytes: 1, counted_quota_bytes: 1 },
  ];

  it('sums counted and wire bytes inside [from, to) only', () => {
    const s = summarizeRollups(
      rows,
      new Date('2026-06-01T00:00:00Z'),
      new Date('2026-07-01T00:00:00Z'),
    );
    expect(s).toEqual({ countedBytes: 250, wireBytes: 550, rxBytes: 300, txBytes: 250 });
  });

  it('computes percent, caps the bar, flags over-limit; unlimited is null', () => {
    expect(fuseProgress(250, 500)).toEqual({ percent: 50, barPercent: 50, overLimit: false });
    expect(fuseProgress(600, 500).barPercent).toBe(100);
    expect(fuseProgress(600, 500).overLimit).toBe(true);
    expect(fuseProgress(250, null).percent).toBeNull();
    expect(fuseProgress(0, 0)).toEqual({ percent: 100, barPercent: 100, overLimit: true });
  });

  it('formats bytes', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KiB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MiB');
  });
});
