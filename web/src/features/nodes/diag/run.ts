import type { DiagProgressEventDto, ReachabilityProbeResultDto } from './api';
import {
  initialProgress,
  parseReachabilityResult,
  reduceProgress,
  upsertMatrix,
  type ProgressState,
  type RttMatrixRow,
} from './events';

export type Run = { progress: ProgressState; matrix: RttMatrixRow[]; timedOut: boolean };
export type Probe = { id: string; result: ReachabilityProbeResultDto | null };

export function applyProgress(run: Run, event: DiagProgressEventDto): Run {
  if (run.progress.completed) {
    // A terminal stream event can beat the matching HTTP receipt, which
    // includes extra timings. Keep the first result and fill only missing RTTs.
    if (event.task_id !== run.progress.taskId || event.seq !== run.progress.maxSeq || !event.completed) return run;
    const segments = run.progress.segments.map(segment => {
      if (segment.handshake_rtt_ms != null) return segment;
      const timing = event.segments.find(other => other.hop_index === segment.hop_index
        && other.from_node_id === segment.from_node_id && other.to_label === segment.to_label)?.handshake_rtt_ms;
      return timing == null ? segment : { ...segment, handshake_rtt_ms: timing };
    });
    if (segments.every((item, i) => item === run.progress.segments[i])) return run;
    return { ...run, progress: { ...run.progress, segments }, matrix: upsertMatrix(run.matrix, segments) };
  }
  const progress = reduceProgress(run.progress, event);
  if (progress === run.progress) return run;
  return { progress, matrix: upsertMatrix(run.matrix, progress.segments), timedOut: false };
}

export function startRun(id: string, previous?: Run | null): Run {
  return { progress: initialProgress(id), matrix: previous?.matrix ?? [], timedOut: false };
}

/** Reachability has one terminal result and no sequence number. Ignore late replays. */
export function applyProbe(probe: Probe, data: unknown): Probe {
  if (probe.result) return probe;
  const result = parseReachabilityResult(data);
  return result?.probe_id === probe.id ? { id: probe.id, result } : probe;
}
