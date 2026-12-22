import { describe, expect, it } from 'vitest';
import type { DiagProgressEventDto, DiagSegmentResultDto } from './api';
import {
  diagErrorKey,
  initialProgress,
  mergeSegments,
  parseProgressEvent,
  parseReachabilityResult,
  reduceProgress,
  upsertMatrix,
} from './events';
import { startRun, applyProgress } from './run';
import { canRunThroughput } from './forms';

function seg(hop: number, latency: number): DiagSegmentResultDto {
  return {
    hop_index: hop,
    from_node_id: `node-${hop}`,
    to_label: `target-${hop}`,
    latency_ms: latency,
    packet_loss_pct: 0,
    reachable: true,
    error_message: '',
  };
}

function progress(seq: number, extra: Record<string, unknown> = {}): DiagProgressEventDto {
  const parsed = parseProgressEvent({
    task_id: 'task-1', seq, stage_state: 2, completed: false,
    throughput_mbps: 0, segments: [], error: null, ...extra,
  });
  if (!parsed) throw new Error('fixture must parse');
  return parsed;
}

describe('parseProgressEvent', () => {
  it('does not lose fractional DNS duration when SSE completes before HTTP', () => {
    const event = { completed:true,stage_state:3,segments:[{ ...seg(2,35),handshake_rtt_ms:2 }] };
    const first = applyProgress(startRun('task-1'), progress(2, event));
    const final = applyProgress(first,progress(2,{...event,segments:[{...seg(2,12),dns_ms:0.018,handshake_rtt_ms:4}]}));
    expect(final.matrix[0]).toMatchObject({latencyMs:35,handshakeRttMs:2,dnsMs:0.018});
  });
  it('keeps fractional DNS timings separate from handshake and terminal latency', () => {
    const parsed = progress(2, { segments: [{ ...seg(1, 25.2), dns_ms: 0.47, handshake_rtt_ms: 3 },
      { ...seg(2, 11), dns_ms: -1 }, { ...seg(3, 8), packet_loss_pct: 110 }] });
    expect(upsertMatrix([], parsed.segments)).toMatchObject([
      { dnsMs:0.47, handshakeRttMs:3, latencyMs:25.2 },{ dnsMs:undefined, latencyMs:11 }]);
    for (const bad of [{ bytes_transferred:1.5 }, { packets_sent:-1 }, { packets_received:Infinity },
      { jitter_ms:-1 }, { packet_loss_pct:101 }]) expect(parseProgressEvent({ ...parsed, ...bad })).toBeNull();
  });

  it('reads measurements and structured errors only', () => {
    const parsed = progress(3, { throughput_mbps: 42.5 });
    expect(parsed.throughput_mbps).toBe(42.5);
    expect(parsed.segments).toEqual([]);
    expect(parsed.error).toBeNull();
    expect(progress(4, { error_code: 'FORBIDDEN' }).error).toBeNull();
    expect(progress(4, { error: { code: 'FORBIDDEN' } }).error?.code).toBe('FORBIDDEN');
  });

  it('maps event stream stage numbers and structured errors', () => {
    const parsed = parseProgressEvent({
      task_id: 'task-proj',
      seq: 7,
      stage_state: 2,
      completed: false,
      throughput_mbps: 12.5,
      segments: [seg(0, 1.5), seg(1, 2.5)],
      error: { code: 'diag_failed', message: 'boom', params: { hop: '1' } },
    });
    expect(parsed?.stage_state).toBe('running');
    expect(parsed?.segments).toHaveLength(2);
    expect(parsed?.error?.code).toBe('diag_failed');
    expect(parsed?.error?.message).toBe('boom');
    const cases: Array<[number, string]> = [
      [1, 'started'],
      [2, 'running'],
      [3, 'completed'],
      [4, 'failed'],
    ];
    for (const [code, stage] of cases) {
      expect(progress(1, { stage_state: code }).stage_state).toBe(stage);
    }
  });

  it('maps HTTP receipt stage names', () => {
    const cases: Array<[string, string]> = [
      ['started', 'started'],
      ['running', 'running'],
      ['completed', 'completed'],
      ['failed', 'failed'],
    ];
    for (const [raw, stage] of cases) {
      expect(progress(1, { stage_state: raw }).stage_state).toBe(stage);
    }
  });

  it('drops unknown numeric stage_state to null without crashing', () => {
    expect(progress(1, { stage_state: 99 }).stage_state).toBeNull();
    expect(progress(1, { stage_state: 0 }).stage_state).toBeNull();
  });

  it('keeps optional receipt timings and omits missing or invalid measurements', () => {
    const probe = { probe_id: 'p1', latency_ms: 18, reachable: true };
    const receipt = (timing: unknown) => progress(4, {
      segments: [{ ...seg(0, 18), handshake_rtt_ms: timing }],
    }).segments[0];
    expect(receipt(5)).toMatchObject({ latency_ms: 18, handshake_rtt_ms: 5 });
    expect(parseReachabilityResult({ ...probe, dns_ms: 6 })).toMatchObject({ latency_ms: 18, dns_ms: 6 });
    for (const timing of [null, undefined, 0, -1, 2.5, '7', Infinity, 2 ** 32]) {
      expect(receipt(timing)).not.toHaveProperty('handshake_rtt_ms');
      expect(parseReachabilityResult({ ...probe, dns_ms: timing })).not.toHaveProperty('dns_ms');
    }
  });

  it('rejects malformed payloads and drops malformed segments', () => {
    expect(parseProgressEvent(null)).toBeNull();
    expect(parseProgressEvent({ task_id: 1 })).toBeNull();
    const parsed = parseProgressEvent({
      task_id: 't1',
      seq: 1,
      completed: false,
      throughput_mbps: 0,
      segments: [{ hop_index: 'x' }, seg(1, 2)],
    });
    expect(parsed?.segments).toHaveLength(1);
    expect(parsed?.stage_state).toBeNull();
  });
});

describe('reduceProgress seq dedupe + segment accumulation', () => {
  it('dedupes replays, ignores other tasks, merges by hop', () => {
    let state = initialProgress('task-1');
    state = reduceProgress(
      state,
      progress(1, { segments: [seg(0, 10)] }),
    );
    const replay = reduceProgress(
      state,
      progress(1, { segments: [seg(0, 999)] }),
    );
    expect(replay).toBe(state);
    expect(replay.segments[0]?.latency_ms).toBe(10);

    const other = reduceProgress(
      state,
      progress(2, { task_id: 'task-2', segments: [seg(1, 5)] }),
    );
    expect(other).toBe(state);

    state = reduceProgress(
      state,
      progress(2, { segments: [seg(1, 5), seg(0, 11)] }),
    );
    expect(state.segments.map((s) => s.hop_index)).toEqual([0, 1]);
    expect(state.segments[0]?.latency_ms).toBe(11);
  });

  it('finishes on a failed event without inventing segment measurements', () => {
    let state = initialProgress('task-1');
    state = reduceProgress(state, progress(1));
    expect(state.segments).toEqual([]);
    state = reduceProgress(state, progress(2, { error: { code: 'FORBIDDEN' }, stage_state: 4 }));
    expect(state.completed).toBe(true);
    expect(state.error?.code).toBe('FORBIDDEN');
  });
});

describe('mergeSegments / upsertMatrix', () => {
  it('mergeSegments replaces same-hop entries and sorts', () => {
    expect(mergeSegments([seg(1, 1)], [seg(0, 2), seg(1, 3)]).map((s) => s.latency_ms)).toEqual([2, 3]);
  });

  it('matrix upserts by from->to with latest sample winning', () => {
    const rows = upsertMatrix([], [seg(0, 10)]);
    const rows2 = upsertMatrix(rows, [seg(0, 20), seg(1, 5)]);
    expect(rows2).toHaveLength(2);
    expect(rows2[0]?.latencyMs).toBe(20);
  });
});

describe('reachability + capability gates', () => {
  it('parses reachability results defensively', () => {
    expect(
      parseReachabilityResult({ probe_id: 'p1', reachable: true, latency_ms: 3, resolved_ip: '1.2.3.4', error_message: '' })?.resolved_ip,
    ).toBe('1.2.3.4');
    expect(parseReachabilityResult({ probe_id: 'p1' })).toBeNull();
  });

  it('requires the advertised throughput capability', () => {
    expect(canRunThroughput([])).toBe(false);
    expect(canRunThroughput(['speedtest.run'])).toBe(true);
    expect(canRunThroughput(['speedtest:run'])).toBe(false);
    expect(canRunThroughput(['diag.reachability'])).toBe(false);
  });

  it('maps network denials and handles unknown codes', () => {
    expect(diagErrorKey('SSRF_BLOCKED')).toBe('errors.ssrfBlocked');
    expect(diagErrorKey('FORBIDDEN')).toBe('errors.forbidden');
    expect(diagErrorKey('SOMETHING_NEW')).toBe('errors.generic');
  });
});
