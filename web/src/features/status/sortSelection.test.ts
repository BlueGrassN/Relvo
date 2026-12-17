import { describe, expect, it } from 'vitest';
import { moveSortDraftItem, reconcileSortDraft } from './sortSelection';

const selection = ['r1', 'r2'];
const draft = [
  { route_id: 'r2', sort_order: 19 },
  { route_id: 'r1', sort_order: 7 },
];

describe('reconcileSortDraft', () => {
  it('preserves edited row order and values for a new array with the same selected IDs', () => {
    expect(reconcileSortDraft(draft, [...selection])).toBe(draft);
    expect(reconcileSortDraft(draft, [...selection].reverse())).toBe(draft);
    expect(draft).toEqual([
      { route_id: 'r2', sort_order: 19 },
      { route_id: 'r1', sort_order: 7 },
    ]);
  });

  it.each([
    { change: 'an addition', ids: ['r1', 'r2', 'r3'] },
    { change: 'a removal', ids: ['r2'] },
    { change: 'a same-size replacement', ids: ['r1', 'r3'] },
    { change: 'clearing the selection', ids: [] },
  ])('invalidates the draft after $change even when the original selection returns', ({ ids }) => {
    const invalidated = reconcileSortDraft(draft, ids);
    expect(invalidated).toBeNull();
    expect(reconcileSortDraft(invalidated, selection)).toBeNull();
  });

  it('does not accept duplicate IDs or an empty draft', () => {
    expect(reconcileSortDraft([draft[0], draft[0]], selection)).toBeNull();
    expect(reconcileSortDraft(draft, ['r1', 'r1'])).toBeNull();
    expect(reconcileSortDraft([], [])).toBeNull();
  });

  it('accepts a freshly opened draft for the changed selection', () => {
    const changed = ['r1', 'r3'];
    expect(reconcileSortDraft(draft, changed)).toBeNull();
    const reopened = changed.map((route_id, sort_order) => ({ route_id, sort_order }));
    expect(reconcileSortDraft(reopened, changed)).toBe(reopened);
  });
});

describe('moveSortDraftItem', () => {
  it('moves one row up or down and recalculates zero-based orders without modifying the input', () => {
    const movedDown = moveSortDraftItem(draft, 0, 1);
    expect(movedDown).toEqual([
      { route_id: 'r1', sort_order: 0 },
      { route_id: 'r2', sort_order: 1 },
    ]);
    expect(moveSortDraftItem(movedDown, 1, -1)).toEqual([
      { route_id: 'r2', sort_order: 0 },
      { route_id: 'r1', sort_order: 1 },
    ]);
    expect(draft.map(({ sort_order }) => sort_order)).toEqual([19, 7]);
  });

  it('leaves drafts unchanged at either boundary and cannot revive an invalidated draft', () => {
    expect(moveSortDraftItem(draft, 0, -1)).toBe(draft);
    expect(moveSortDraftItem(draft, 1, 1)).toBe(draft);
    expect(moveSortDraftItem(null, 0, 1)).toBeNull();
  });
});
