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
  via_endpoint: string;
  server_name: string;
  pinned_spki_sha256: string;
}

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

export interface DiagApi {
  /** `nodeId` = probing/dispatching node (path segment only, never in the body). */
  triggerSegment(nodeId: string, request: DiagTaskRequestDto): Promise<DiagProgressEventDto>;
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

async function submitDiagnostic(path: string, body: DiagTaskRequestDto | DiagThroughputRequestDto) {
  const progress = parseProgressEvent(await apiRequest('POST', path, { body }));
  if (!progress || progress.task_id !== body.task_id) throw new Error('Invalid diagnostic receipt');
  return progress;
}

export const diagApi: DiagApi = {
  triggerSegment: (nodeId, request) =>
    submitDiagnostic(diagSegmentPath(nodeId), request),
  triggerThroughput: (nodeId, request) =>
    submitDiagnostic(diagThroughputPath(nodeId), request),
  probeReachability: (nodeId, request) =>
    apiRequest('POST', diagReachabilityPath(nodeId), { body: request }),
};
