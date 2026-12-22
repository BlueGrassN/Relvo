import { parseSegments } from '../nodes/diag/events';

/** One accumulated diagnostic segment (mirrors `DiagSegmentResultDto`). */
export interface LinkHistory {
  samples:number;
  min_ms:number;
  avg_ms:number;
  p95_ms:number;
  max_ms:number;
  jitter_ms:number;
  loss_pct:number;
  history:Array<{ at:number; latency_ms:number | null; packet_loss_pct:number }>;
}

export interface DiagSegment {
  stats?: LinkHistory;
  fromNodeId: string;
  toLabel: string;
  latencyMs: number;
  packetLossPct: number;
  reachable: boolean;
  at: string;
}

export function parseDiagSegments(payload: unknown, receivedAtIso: string): DiagSegment[] {
  if (!payload || typeof payload !== 'object' || !('segments' in payload)) return [];
  return parseSegments(payload.segments)
    .filter(seg => seg.from_node_id && seg.to_label)
    .map(seg => ({
      fromNodeId: seg.from_node_id,
      toLabel: seg.to_label,
      latencyMs: seg.latency_ms,
      packetLossPct: seg.packet_loss_pct,
      reachable: seg.reachable,
      at: receivedAtIso,
    }));
}

export interface HeatmapModel {
  rows: string[];
  cols: string[];
  /** cells[row][col] — latest segment wins, null when unobserved. */
  cells: (DiagSegment | null)[][];
}

/** Build the from×to matrix; latest segment per pair wins. Labels prettified by caller. */
export function buildHeatmap(segments: readonly DiagSegment[]): HeatmapModel {
  const latest = new Map<string, DiagSegment>();
  for (const seg of segments) latest.set(`${seg.fromNodeId}→${seg.toLabel}`, seg);
  const rows = [...new Set(segments.map((s) => s.fromNodeId))].sort();
  const cols = [...new Set(segments.map((s) => s.toLabel))].sort();
  const cells = rows.map((row) =>
    cols.map((col) => latest.get(`${row}→${col}`) ?? null),
  );
  return { rows, cols, cells };
}

/** Cell color intensity 0..1 from latency (log-ish scale, capped at 300ms). */
export function latencyIntensity(latencyMs: number, reachable: boolean): number {
  if (!reachable) return 1;
  return Math.min(1, Math.log1p(Math.max(0, latencyMs)) / Math.log1p(300));
}
