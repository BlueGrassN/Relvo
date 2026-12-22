export interface SortOrderItem {
  route_id: string;
  sort_order: number;
}

/** Preserve edits for the same nonempty selection. An invalidated draft stays null until reopened. */
export function reconcileSortDraft(
  draft: readonly SortOrderItem[] | null,
  selectedIds: readonly string[],
): readonly SortOrderItem[] | null {
  if (!draft?.length || draft.length !== selectedIds.length) return null;
  const remaining = new Set(selectedIds);
  return draft.every(({ route_id }) => remaining.delete(route_id)) ? draft : null;
}

/** Null on duplicate route or non-integer sort value. */
export function buildSortOrders(items: readonly SortOrderItem[]) {
  const seen = new Set<string>();
  for (const i of items) {
    if (seen.has(i.route_id) || !Number.isInteger(i.sort_order)) return null;
    seen.add(i.route_id);
  }
  return items.map((i) => ({ route_id: i.route_id, sort_order: i.sort_order }));
}

export function moveSortDraftItem(
  items: readonly SortOrderItem[] | null,
  index: number,
  direction: -1 | 1,
): readonly SortOrderItem[] | null {
  return reorderSortDraft(items, index, index + direction);
}

export function reorderSortDraft(
  items: readonly SortOrderItem[] | null,
  index: number,
  target: number,
): readonly SortOrderItem[] | null {
  if (!items || index === target || !Number.isInteger(index) || !Number.isInteger(target) || index < 0 || index >= items.length || target < 0 || target >= items.length) return items;
  const next = [...items];
  next.splice(target, 0, ...next.splice(index, 1));
  return next.map((item, i) => ({ ...item, sort_order: i }));
}
