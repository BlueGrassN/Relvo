import { describe, expect, it } from 'vitest';
import { combineReceipts, reviewBatch } from '../status/batchPreview';
import { type BatchOpsRequest, verifyBatchReceipt } from '../status/batchReceipt';
import { reorderSortDraft } from '../status/sortSelection';

const submitted: BatchOpsRequest = { mode: 'best_effort', op: 'switch_egress', route_ids: ['a', 'b'], params: { egress_node_id: 'node' } };
const change = { before: ['old'], after: ['new'], config_revision: 'rev-A', affected_node_count: 2 };
const ok = { index: 0, route_id: 'a', ok: true, change };
const fail = { index: 1, route_id: 'b', ok: false, error: { code: 'CONFLICT', request_id: 'r3', details: {}, message: 'occupied' } };
const preview = { mode: 'best_effort', op: 'switch_egress', results: [fail, ok] };

describe('reviewed batch writes', () => {
  it('only submits ready rules and separates skips from confirmed outcomes', () => {
    const reviewed = reviewBatch(preview, submitted)!;
    expect(reviewed.allowed).toBe(true);
    expect(reviewed.request).toEqual({ ...submitted, route_ids: ['a'], expected_revisions: { a: 'rev-A' } });
    const applied = verifyBatchReceipt({ ...preview, results: [ok] }, reviewed.request);
    expect(combineReceipts(applied, reviewed)).toMatchObject({ succeeded: 1, failed: 1, results: [
      { index: 0, route_id: 'a', ok: true }, { ...fail, skipped: true },
    ] });
  });
  it('displays errors but blocks atomic writes when one preview failed', () => {
    const draft = { ...submitted, mode: 'atomic' as const };
    const value = { ...preview, mode: 'atomic' };
    expect(reviewBatch(value, draft)?.allowed).toBe(false);
    expect(verifyBatchReceipt(value, draft).kind).toBe('unknown');
  });
  it.each([
    [ok], [fail, fail], [ok, { ...fail, route_id: 'c' }], [ok, { ...fail, change }],
    [fail, { ...ok, change: undefined }], [fail, { ...ok, change: { ...change, config_revision: '' } }],
  ])('rejects incomplete or stale previews', (...results) => {
    expect(reviewBatch({ ...preview, results }, submitted)).toBeNull();
  });
  it('moves a dragged row across arbitrary positions and updates all sort values', () => {
    const initial = ['a', 'b', 'c'].map((route_id, sort_order) => ({ route_id, sort_order }));
    expect(reorderSortDraft(initial, 2, 0)).toEqual(['c', 'a', 'b'].map((route_id, sort_order) => ({ route_id, sort_order })));
    expect(reorderSortDraft(initial, -1, 2)).toBe(initial);
    expect(reorderSortDraft(initial, 0, 3)).toBe(initial);
  });
});
