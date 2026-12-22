import { verifyBatchReceipt, type BatchOpsRequest, type BatchReceipt, type BatchOpKind } from './batchReceipt';

type Receipt = Extract<BatchReceipt, { kind: 'verified' }>;
interface Change {
  before: string[];
  after: string[];
  config_revision: string;
  affected_node_count: number;
}

export interface ReviewedBatch {
  /** Only successfully previewed items are eligible for a best-effort write. */
  request: BatchOpsRequest;
  rows: Receipt['results'];
  changes: Map<string, Change>;
  allowed: boolean;
}

export function needsPreview(op: BatchOpKind) {
  return op === 'replace_target' || op === 'switch_ingress' || op === 'switch_egress';
}

function validChange(change: unknown): change is Change {
  if (!change || typeof change !== 'object') return false;
  const c = change as Record<string, unknown>;
  return typeof c.config_revision === 'string' && !!c.config_revision.trim()
    && typeof c.affected_node_count === 'number' && Number.isSafeInteger(c.affected_node_count) && c.affected_node_count >= 0
    && [c.before, c.after].every(list => Array.isArray(list) && list.length && list.every(v => typeof v === 'string'));
}

/** In atomic mode previews still describe each error. Actual atomic receipts
 * keep the stricter all-success contract enforced by verifyBatchReceipt. */
export function reviewBatch(value: unknown, submitted: BatchOpsRequest): ReviewedBatch | null {
  if (!value || typeof value !== 'object' || !('mode' in value) || value.mode !== submitted.mode
    || !('results' in value) || !Array.isArray(value.results) || !needsPreview(submitted.op)) return null;
  const receipt = verifyBatchReceipt({ ...value, mode: 'best_effort' }, { ...submitted, mode: 'best_effort' });
  if (receipt.kind !== 'verified') return null;
  const changes = new Map<string, Change>();
  for (const row of value.results) {
    if (row.ok) {
      if (!validChange(row.change)) return null;
      changes.set(row.route_id, row.change);
    } else if (!row.error || row.change) return null;
  }
  const route_ids = receipt.results.filter(r => r.ok).map(r => r.route_id);
  const expected_revisions = Object.fromEntries(route_ids.map(id => [id, changes.get(id)!.config_revision]));
  return {
    request: { ...submitted, route_ids, expected_revisions },
    rows: receipt.results,
    changes,
    allowed: route_ids.length > 0 && (submitted.mode === 'best_effort' || receipt.failed === 0),
  };
}

export function combineReceipts(receipt: BatchReceipt, preview: ReviewedBatch | null): BatchReceipt {
  if (!preview || receipt.kind !== 'verified') return receipt;
  const applied = new Map(receipt.results.map(row => [row.route_id, row]));
  const results = preview.rows.map(r => r.ok ? { ...applied.get(r.route_id)!, index: r.index } : { ...r, skipped: true });
  return { ...receipt, results, failed: results.length - receipt.succeeded };
}
