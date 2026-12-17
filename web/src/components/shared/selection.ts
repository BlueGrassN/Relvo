/**
 * Pure row-selection logic for {@link DataTable} (unit-tested, no DOM).
 *
 * Click semantics: a plain click toggles the row and moves the anchor;
 * Shift+click selects the inclusive range between the anchor row and
 * the clicked row within the currently rendered page order.
 */

export interface RowSelectionResult<Key extends string = string> {
  selected: ReadonlySet<Key>;
  anchor: Key | null;
}

/** Toggle one row; anchor always moves to the clicked row. */
export function toggleRow<Key extends string>(
  selected: ReadonlySet<Key>,
  key: Key,
): RowSelectionResult<Key> {
  const next = new Set(selected);
  if (next.has(key)) {
    next.delete(key);
  } else {
    next.add(key);
  }
  return { selected: next, anchor: key };
}

/**
 * Shift-range selection: add every key between `anchor` and `key`
 * (inclusive, in `orderedKeys` order) to the selection. Falls back to
 * a plain toggle when there is no anchor or either key is off-page.
 */
export function selectRange<Key extends string>(
  selected: ReadonlySet<Key>,
  anchor: Key | null,
  key: Key,
  orderedKeys: readonly Key[],
): RowSelectionResult<Key> {
  const anchorIndex = anchor === null ? -1 : orderedKeys.indexOf(anchor);
  const keyIndex = orderedKeys.indexOf(key);
  if (anchorIndex === -1 || keyIndex === -1) {
    return toggleRow(selected, key);
  }
  const next = new Set(selected);
  const [from, to] = anchorIndex <= keyIndex ? [anchorIndex, keyIndex] : [keyIndex, anchorIndex];
  for (let index = from; index <= to; index += 1) {
    const rangeKey = orderedKeys[index];
    if (rangeKey !== undefined) next.add(rangeKey);
  }
  return { selected: next, anchor: key };
}

/** Dispatch plain vs Shift+click to the right pure helper. */
export function applyRowClick<Key extends string>(
  selected: ReadonlySet<Key>,
  anchor: Key | null,
  key: Key,
  orderedKeys: readonly Key[],
  shiftKey: boolean,
): RowSelectionResult<Key> {
  return shiftKey ? selectRange(selected, anchor, key, orderedKeys) : toggleRow(selected, key);
}
