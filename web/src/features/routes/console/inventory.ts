import type { PageResponse } from '../routesApi';

const MAX_PAGES = 50;
const MEMBER_CONCURRENCY = 8;
export const MAX_GROUPS = 2_000;
export const MAX_NODES = 10_000;

// An explicit page request is still a single page. Unfiltered pickers need
// a complete, consistent list before they can decide which nodes are usable.
export async function inventoryPages<T extends { id: string }>(
  fetch: (page: number) => Promise<PageResponse<T>>,
  limit: number,
  signal?: AbortSignal,
): Promise<PageResponse<T>> {
  const rows: T[] = [];
  const seen = new Set<string>();
  let total: number | undefined;
  let size: number | undefined;
  for (let page = 1; page <= MAX_PAGES; page++) {
    signal?.throwIfAborted();
    const result = await fetch(page);
    signal?.throwIfAborted();
    total ??= result.total;
    size ??= result.per_page;
    if (!Number.isSafeInteger(total) || total < 0 || total > limit || total !== result.total
        || !Number.isSafeInteger(size) || size < 1 || size > 200 || size !== result.per_page
        || result.page !== page || !Array.isArray(result.items)
        || result.items.length !== Math.min(size, total - rows.length)) {
      throw new Error('Incomplete routing inventory');
    }
    for (const row of result.items) {
      if (!row?.id || seen.has(row.id)) throw new Error('Inconsistent routing inventory');
      rows.push(row);
      seen.add(row.id);
    }
    if (rows.length === total) return { ...result, items: rows, page: 1 };
  }
  throw new Error('Routing inventory exceeds page limit');
}

// Keep the original group order and limit outstanding membership requests.
// Stop scheduling new work if this operator's read has been retired.
export async function membershipRows<T>(
  groups: readonly { id: string }[],
  fetch: (id: string) => Promise<T[]>,
  live?: () => boolean,
): Promise<T[]> {
  if (groups.length > MAX_GROUPS) throw new Error('Too many membership requests');
  let cursor = 0;
  const results: T[][] = [];
  const worker = async () => {
    while (cursor < groups.length && (!live || live())) {
      const index = cursor++;
      results[index] = await fetch(groups[index].id);
    }
  };
  await Promise.all(Array.from({ length: Math.min(groups.length, MEMBER_CONCURRENCY) }, worker));
  return results.flat();
}
