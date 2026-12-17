import { describe, expect, it, vi } from 'vitest';
import { inventoryPages, MAX_GROUPS, membershipRows } from './inventory';

const data = Array.from({ length: 405 }, (_, i) => ({ id: 'row-' + i }));
const page = async (n: number) => ({
  page: n, per_page: 200, total: data.length, items: data.slice((n - 1) * 200, n * 200),
});

describe('complete admin route inventory', () => {
  it('loads every page in order, preserving all rows after the 200th', async () => {
    const load = vi.fn(page);
    const all = await inventoryPages(load, 1000);
    expect(load.mock.calls).toEqual([[1], [2], [3]]);
    expect(all.items).toEqual(data);
  });
  it('does not publish truncated, unstable, repeated or oversized pages', async () => {
    await expect(inventoryPages(page, 400)).rejects.toThrow();
    await expect(inventoryPages(async n => ({ ...await page(n), page: 1 }), 500)).rejects.toThrow();
    await expect(inventoryPages(async n => ({ ...await page(n), items: data.slice(0, 200) }), 500)).rejects.toThrow();
    await expect(inventoryPages(async n => ({ ...await page(n), total: 404 + n }), 500)).rejects.toThrow();
    await expect(inventoryPages(async n => ({ ...await page(n), items: [] }), 500)).rejects.toThrow();
  });
  it('stops requesting pages once the scope is retired', async () => {
    const controller = new AbortController();
    const load = vi.fn(async (n: number) => { controller.abort(); return page(n); });
    await expect(inventoryPages(load, 500, controller.signal)).rejects.toThrow();
    expect(load).toHaveBeenCalledTimes(1);
  });
  it('limits membership read concurrency while preserving input order', async () => {
    let pending = 0;
    let peak = 0;
    const load = vi.fn(async (id: string) => {
      pending++;
      peak = Math.max(peak, pending);
      await Promise.resolve();
      pending--;
      return [{ id }];
    });
    expect(await membershipRows(data, load)).toEqual(data);
    expect(peak).toBe(8);
    expect(load).toHaveBeenCalledTimes(data.length);
    await expect(membershipRows(Array(MAX_GROUPS + 1).fill(data[0]), load)).rejects.toThrow();
    expect(load).toHaveBeenCalledTimes(data.length);
  });
});
