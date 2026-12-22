/** Comma/whitespace split, trim, dedupe (replace semantics; empty clears). */
export function parseTagInput(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\s,]+/)) {
    if (part && !seen.has(part)) { seen.add(part); out.push(part); }
  }
  return out;
}
export type RateLimitFieldState = { mode: 'unchanged' } | { mode: 'set'; value: number } | { mode: 'clear' };
/** Double-Option rule: unchanged omitted, clear = null, set = value; null if both unchanged. */
export function buildRateLimitParams(up: RateLimitFieldState, down: RateLimitFieldState) {
  const params: { bandwidth_up_bps?: number | null; bandwidth_down_bps?: number | null } = {};
  if (up.mode === 'set') params.bandwidth_up_bps = up.value;
  if (up.mode === 'clear') params.bandwidth_up_bps = null;
  if (down.mode === 'set') params.bandwidth_down_bps = down.value;
  if (down.mode === 'clear') params.bandwidth_down_bps = null;
  return params.bandwidth_up_bps === undefined && params.bandwidth_down_bps === undefined ? null : params;
}
/** A batch confirmation is valid only for the same nonempty set of route IDs. */
export function matchesBatchSelection(openedIds: readonly string[] | null, selectedIds: readonly string[]): boolean {
  if (!openedIds?.length || openedIds.length !== selectedIds.length) return false;
  const remaining = new Set(selectedIds);
  return openedIds.every((id) => remaining.delete(id));
}
