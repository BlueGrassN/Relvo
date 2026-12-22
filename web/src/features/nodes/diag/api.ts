import { z } from 'zod';
import { apiRequest } from '../../../api/request';
import { parseProgressEvent } from './events';

export interface DiagTaskRequestDto {
  task_id: string;
  rule_id: string;
  target_host: string;
  target_port: number;
  probe_count: number;
  timeout_ms: number;
  include_hops: boolean;
}

export interface DiagThroughputRequestDto {
  task_id: string;
  target_node_id: string;
  endpoint: string;
  scheme: string;
  duration_secs: number;
  streams: number;
  protocol?: 'tcp' | 'udp';
  max_bytes?: number;
  bandwidth_bps?: number;
  via_endpoint: string;
  server_name: string;
  pinned_spki_sha256: string;
}

export type PathThroughputRequest = Pick<DiagThroughputRequestDto,
  'task_id' | 'duration_secs' | 'protocol' | 'streams' | 'bandwidth_bps' | 'max_bytes'> & { rule_id: string };

export interface DiagSegmentResultDto {
  hop_index: number;
  from_node_id: string;
  to_label: string;
  latency_ms: number;
  packet_loss_pct: number;
  reachable: boolean;
  error_message: string;
  /** Handshake RTT (whole ms); absent when the agent reported none. */
  handshake_rtt_ms?: number | null;
  dns_ms?: number | null;
}

export interface DiagErrorDto {
  code: string;
  message: string;
  params: Record<string, string>;
}

export interface DiagProgressEventDto {
  task_id: string;
  seq: number;
  stage_state?: 'started' | 'running' | 'completed' | 'failed' | null;
  completed: boolean;
  throughput_mbps: number;
  bytes_transferred?: number;
  packets_sent?: number;
  packets_received?: number;
  packet_loss_pct?: number;
  jitter_ms?: number;
  segments: DiagSegmentResultDto[];
  error?: DiagErrorDto | null;
}

export interface ReachabilityProbeRequestDto {
  probe_id: string;
  host: string;
  port: number;
  timeout_ms: number;
}

export interface ReachabilityProbeResultDto {
  probe_id: string;
  reachable: boolean;
  latency_ms: number;
  resolved_ip: string;
  error_message: string;
  /** DNS resolution elapsed (whole ms); absent when the agent reported none. */
  dns_ms?: number | null;
}

const listenerResult = z.object({
  node_id:z.uuid(), rule_id:z.uuid(), listening:z.boolean(), reachable:z.boolean(),
  latency_ms:z.number().finite().nonnegative(), checked_from_node_id:z.uuid(),
});

export type ListenerResult = z.infer<typeof listenerResult>;

export interface DiagApi {
  checkListener(nodeId: string, ruleId: string, taskId: string): Promise<ListenerResult>;
  /** `nodeId` = probing/dispatching node (path segment only, never in the body). */
  triggerSegment(nodeId: string, request: DiagTaskRequestDto): Promise<DiagProgressEventDto>;
  triggerPathThroughput(nodeId: string, request: PathThroughputRequest): Promise<DiagProgressEventDto>;
  triggerThroughput(nodeId: string, request: DiagThroughputRequestDto): Promise<DiagProgressEventDto>;
  probeReachability(nodeId: string, request: ReachabilityProbeRequestDto): Promise<ReachabilityProbeResultDto>;
}

const enc = encodeURIComponent;

/** `POST /api/v1/nodes/{node_id}/diag-segment` path. */
export function diagSegmentPath(nodeId: string): string {
  return `/api/v1/nodes/${enc(nodeId)}/diag-segment`;
}

/** `POST /api/v1/nodes/{node_id}/diag-throughput` path. */
export function diagThroughputPath(nodeId: string): string {
  return `/api/v1/nodes/${enc(nodeId)}/diag-throughput`;
}

/** `POST /api/v1/nodes/{node_id}/diag-reachability` path (landed backend). */
export function diagReachabilityPath(nodeId: string): string {
  return `/api/v1/nodes/${enc(nodeId)}/diag-reachability`;
}

async function submitDiagnostic(path: string, body: DiagTaskRequestDto | DiagThroughputRequestDto | PathThroughputRequest) {
  const progress = parseProgressEvent(await apiRequest('POST', path, { body }));
  if (!progress || progress.task_id !== body.task_id) throw new Error('Invalid diagnostic receipt');
  return progress;
}

export const diagApi: DiagApi = {
  async checkListener(nodeId, ruleId, taskId) {
    const value = await apiRequest('POST', '/api/v1/nodes/' + enc(nodeId) + '/diag-listener', {
      body: { rule_id: ruleId, task_id: taskId },
    });
    const result = listenerResult.parse(value);
    if (result.node_id !== nodeId || result.rule_id !== ruleId || result.checked_from_node_id === nodeId
      || result.checked_from_node_id === '00000000-0000-0000-0000-000000000000') {
      throw new Error('Mismatched listener receipt');
    }
    return result;
  },
  triggerSegment: (nodeId, request) =>
    submitDiagnostic(diagSegmentPath(nodeId), request),
  triggerPathThroughput: (nodeId, request) =>
    submitDiagnostic(diagThroughputPath(nodeId) + '-path', request),
  triggerThroughput: (nodeId, request) =>
    submitDiagnostic(diagThroughputPath(nodeId), request),
  probeReachability: (nodeId, request) =>
    apiRequest('POST', diagReachabilityPath(nodeId), { body: request }),
};
