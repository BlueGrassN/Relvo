import type { ApiErrorBody } from '../../api/client';
import type { BatchMode, TargetDto } from '../routes/routesApi';

export const BATCH_OP_KINDS = ['replace_target', 'switch_ingress', 'switch_egress', 'set_tags', 'set_rate_limit', 'set_sort_order', 'suspend', 'resume'] as const;
export type BatchOpKind = typeof BATCH_OP_KINDS[number];
export interface BatchOpParams {
  targets?: TargetDto[]; ingress_group_id?: string; pinned_ingress_node_id?: string;
  egress_group_id?: string; egress_node_id?: string; egress_endpoint?: string;
  bandwidth_up_bps?: number | null; bandwidth_down_bps?: number | null;
  tags?: string[]; sort_orders?: { route_id: string; sort_order: number }[];
}
export interface BatchOpsRequest { mode: BatchMode; op: BatchOpKind; route_ids: string[]; params: BatchOpParams; expected_revisions?: Record<string, string> }
export interface BatchOpItemResult { index: number; route_id: string; ok: boolean; skipped?: boolean; error?: ApiErrorBody | null }
export interface BatchOpsResponse { mode: BatchMode; op: BatchOpKind; results: BatchOpItemResult[] }

type SubmittedBatch = Readonly<Pick<BatchOpsRequest, 'mode' | 'op'>> & { readonly route_ids: readonly string[] };
export type BatchReceipt =
  | ({ kind: 'verified'; succeeded: number; failed: number } & BatchOpsResponse)
  | { kind: 'unknown' };

const UNKNOWN = { kind: 'unknown' } as const;
const ERROR_CODES = {
  UNAUTHORIZED: true, FORBIDDEN: true, NOT_FOUND: true, BAD_REQUEST: true, CONFLICT: true,
  RATE_LIMITED: true, LOOP_DETECTED: true, QUOTA_EXCEEDED: true, SSRF_BLOCKED: true,
  VALIDATION_FAILED: true, INTERNAL_ERROR: true,
} satisfies Record<ApiErrorBody['code'], true>;

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

function isBatchOpKind(value: unknown): value is BatchOpKind {
  return BATCH_OP_KINDS.some((kind) => kind === value);
}

function isItemError(value: unknown): value is ApiErrorBody {
  const body = record(value);
  if (!body) return false;
  const { code, message, details, request_id } = body;
  const entries = record(details);
  return typeof code === 'string' && Object.hasOwn(ERROR_CODES, code)
    && typeof message === 'string' && entries !== null
    && Object.values(entries).every((entry) => typeof entry === 'string')
    && typeof request_id === 'string' && request_id.length > 0;
}

/** Acknowledgement is not evidence for another request or an incomplete result. */
export function verifyBatchReceipt(value: unknown, submitted: SubmittedBatch): BatchReceipt {
  const payload = record(value);
  if (!payload) return UNKNOWN;
  const { mode, op, results: rows } = payload;
  if ((mode !== 'atomic' && mode !== 'best_effort') || mode !== submitted.mode
    || op !== submitted.op || !isBatchOpKind(op) || !Array.isArray(rows)) return UNKNOWN;
  // Match the server's first-seen deduplication, without modifying the POST.
  const ids = [...new Set(submitted.route_ids)];
  if (ids.length === 0 || rows.length !== ids.length) return UNKNOWN;

  const results: BatchOpItemResult[] = [];
  let succeeded = 0;
  for (const value of rows) {
    const item = record(value);
    if (!item) return UNKNOWN;
    const { index, route_id, ok } = item;
    if (typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0 || index >= ids.length
      || results[index] !== undefined || typeof route_id !== 'string' || route_id !== ids[index]
      || typeof ok !== 'boolean' || (mode === 'atomic' && !ok)) return UNKNOWN;

    let error: ApiErrorBody | null | undefined;
    if (item.error === null) error = null;
    else if (item.error !== undefined) {
      if (ok || !isItemError(item.error)) return UNKNOWN;
      error = item.error;
    }
    results[index] = { index, route_id, ok, ...(error === undefined ? {} : { error }) };
    if (ok) succeeded += 1;
  }
  // Valid unique indices plus exact cardinality ensure there are no holes.
  return { kind: 'verified', mode, op, results, succeeded, failed: ids.length - succeeded };
}
