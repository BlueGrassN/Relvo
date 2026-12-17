import type {
  DiagProgressEventDto,
  DiagSegmentResultDto,
  ReachabilityProbeResultDto,
} from './api';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSegment(value: unknown): value is DiagSegmentResultDto {
  if (!isRecord(value)) return false;
  return (
    typeof value['hop_index'] === 'number' &&
    typeof value['from_node_id'] === 'string' &&
    typeof value['to_label'] === 'string' &&
    Number.isFinite(value['latency_ms']) &&
    Number.isFinite(value['packet_loss_pct']) &&
    typeof value['reachable'] === 'boolean'
  );
}

// The event stream uses proto stage numbers. HTTP receipts use the DTO strings.
const STAGE_BY_CODE: Record<number, NonNullable<DiagProgressEventDto['stage_state']>> = {
  1: 'started',
  2: 'running',
  3: 'completed',
  4: 'failed',
};

function parseStageState(value: unknown): DiagProgressEventDto['stage_state'] {
  if (
    value === 'started' ||
    value === 'running' ||
    value === 'completed' ||
    value === 'failed'
  ) {
    return value;
  }
  if (typeof value === 'number') {
    return STAGE_BY_CODE[value] ?? null;
  }
  return null;
}

// The node reports positive whole milliseconds. Zero means no measurement.
function measured(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value > 0 && value <= 0xffff_ffff;
}

export function parseSegments(value: unknown): DiagSegmentResultDto[] {
  if (!Array.isArray(value)) return [];
  return value.filter(isSegment).map(seg => ({
    hop_index: seg.hop_index,
    from_node_id: seg.from_node_id,
    to_label: seg.to_label,
    latency_ms: seg.latency_ms,
    ...(measured(seg.handshake_rtt_ms) && { handshake_rtt_ms: seg.handshake_rtt_ms }),
    packet_loss_pct: seg.packet_loss_pct,
    reachable: seg.reachable,
    error_message: typeof seg.error_message === 'string' ? seg.error_message : '',
  }));
}

export function parseProgressEvent(data: unknown): DiagProgressEventDto | null {
  if (!isRecord(data) || typeof data.task_id !== 'string' || !data.task_id
    || typeof data.seq !== 'number' || !Number.isSafeInteger(data.seq) || data.seq < 0
    || typeof data.completed !== 'boolean' || !Array.isArray(data.segments)
    || typeof data.throughput_mbps !== 'number' || !Number.isFinite(data.throughput_mbps)) return null;
  const errorRaw = data.error;
  let error: DiagProgressEventDto['error'] = null;
  if (
    isRecord(errorRaw) &&
    typeof errorRaw['code'] === 'string' && errorRaw['code']
  ) {
    error = {
      code: errorRaw['code'],
      message: typeof errorRaw['message'] === 'string' ? errorRaw['message'] : '',
      params: isRecord(errorRaw['params'])
        ? Object.fromEntries(
            Object.entries(errorRaw['params']).filter(
              (entry): entry is [string, string] => typeof entry[1] === 'string',
            ),
          )
        : {},
    };
  }
  return {
    task_id: data.task_id,
    seq: data.seq,
    stage_state: parseStageState(data.stage_state),
    completed: data.completed,
    throughput_mbps: data.throughput_mbps,
    segments: parseSegments(data.segments),
    error,
  };
}

export function parseReachabilityResult(data: unknown): ReachabilityProbeResultDto | null {
  if (!isRecord(data)) return null;
  if (
    typeof data['probe_id'] !== 'string' ||
    typeof data['reachable'] !== 'boolean' ||
    typeof data['latency_ms'] !== 'number'
  ) {
    return null;
  }
  return {
    probe_id: data['probe_id'],
    reachable: data['reachable'],
    latency_ms: data['latency_ms'],
    ...(measured(data.dns_ms) && { dns_ms: data.dns_ms }),
    resolved_ip: typeof data['resolved_ip'] === 'string' ? data['resolved_ip'] : '',
    error_message: typeof data['error_message'] === 'string' ? data['error_message'] : '',
  };
}

export interface ProgressState {
  taskId: string;
  maxSeq: number;
  stage: DiagProgressEventDto['stage_state'];
  completed: boolean;
  throughputMbps: number;
  segments: DiagSegmentResultDto[];
  error: DiagProgressEventDto['error'];
}

export function initialProgress(taskId: string): ProgressState {
  return {
    taskId,
    maxSeq: -1,
    stage: null,
    completed: false,
    throughputMbps: 0,
    segments: [],
    error: null,
  };
}

/** Merge segments by `hop_index` (latest wins), sorted ascending. */
export function mergeSegments(
  existing: readonly DiagSegmentResultDto[],
  incoming: readonly DiagSegmentResultDto[],
): DiagSegmentResultDto[] {
  const byHop = new Map<number, DiagSegmentResultDto>();
  for (const seg of existing) byHop.set(seg.hop_index, seg);
  for (const seg of incoming) byHop.set(seg.hop_index, seg);
  return [...byHop.values()].sort((a, b) => a.hop_index - b.hop_index);
}

/**
 * Apply one progress event with seq dedupe: replays/stale events
 * (seq ≤ max seen for this task) return the previous state object.
 */
export function reduceProgress(
  prev: ProgressState,
  event: DiagProgressEventDto,
): ProgressState {
  if (event.task_id !== prev.taskId || event.seq <= prev.maxSeq) return prev;
  return {
    taskId: prev.taskId,
    maxSeq: event.seq,
    stage: event.stage_state ?? prev.stage,
    completed: event.completed || event.stage_state === 'completed' || event.stage_state === 'failed',
    throughputMbps: event.throughput_mbps,
    segments: mergeSegments(prev.segments, event.segments),
    error: event.error ?? prev.error,
  };
}

export interface RttMatrixRow {
  key: string;
  hopIndex: number;
  fromNodeId: string;
  toLabel: string;
  latencyMs: number;
  handshakeRttMs?: number;
  lossPct: number;
  reachable: boolean;
  errorMessage: string;
}

/** Upsert matrix rows keyed by `from→to` (latest sample wins). */
export function upsertMatrix(
  existing: readonly RttMatrixRow[],
  segments: readonly DiagSegmentResultDto[],
): RttMatrixRow[] {
  const byKey = new Map(existing.map((row) => [row.key, row]));
  for (const seg of segments) {
    const key = `${seg.from_node_id}->${seg.to_label}`;
    byKey.set(key, {
      key,
      hopIndex: seg.hop_index,
      fromNodeId: seg.from_node_id,
      toLabel: seg.to_label,
      latencyMs: seg.latency_ms,
      handshakeRttMs: seg.handshake_rtt_ms ?? undefined,
      lossPct: seg.packet_loss_pct,
      reachable: seg.reachable,
      errorMessage: seg.error_message,
    });
  }
  return [...byKey.values()].sort(
    (a, b) => a.hopIndex - b.hopIndex || a.key.localeCompare(b.key),
  );
}

export function shortId(id: string): string {
  return id.length > 8 ? id.slice(0, 8) : id;
}

/** Frozen error-code → `diag.errors.*` key map (unknown codes fall back). */
const DIAG_ERROR_KEYS: Record<string, string> = {
  UNAUTHORIZED: 'errors.unauthorized',
  FORBIDDEN: 'errors.forbidden',
  NOT_FOUND: 'errors.notFound',
  BAD_REQUEST: 'errors.badRequest',
  CONFLICT: 'errors.conflict',
  RATE_LIMITED: 'errors.rateLimited',
  LOOP_DETECTED: 'errors.loopDetected',
  QUOTA_EXCEEDED: 'errors.quotaExceeded',
  SSRF_BLOCKED: 'errors.ssrfBlocked',
  VALIDATION_FAILED: 'errors.validation',
  PRO_FEATURE_REQUIRED: 'errors.forbidden',
  INTERNAL_ERROR: 'errors.internalError',
};

export function diagErrorKey(code: string): string {
  return DIAG_ERROR_KEYS[code] ?? 'errors.generic';
}
