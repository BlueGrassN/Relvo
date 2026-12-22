import { inventoryPages, MAX_NODES, membershipRows } from './console/inventory';
import { apiRequest, getWithQuery, type PageQuery, type PageResponse } from '../../api/request';
import type { components } from '../../api/generated';
import type { JsonValue, NodeGroupMemberDto, NodeGroupMultiplierMode, NodeOrigin } from '../nodes/dto';
import type { ProxyProtoMode, OutboundProxyProto } from './proxyProtocol';
import type { ApiErrorBody } from '../../api/client';

/**
 * Routes and traffic wire adapter. The quota endpoints live in
 * quotaLifecycle.ts and are re-exported here for existing consumers.
 *
 * Contract sources (landed): `crates/relvo-panel-core/src/dto/route.rs`,
 * `dto/route_parts.rs`, `dto/enums.rs`, `dto/quota.rs`, `dto/billing.rs`,
 * `dto/envelope.rs`, `dto/node.rs`; handlers in `routes/routes.rs`,
 * `routes/routes/batch.rs`, `routes/traffic/query.rs`, `routes/quotas.rs`.
 * Use generated response types where available. The shared request adapter
 * handles operations whose OpenAPI definitions omit the request body.
 *
 * Lifecycle action disposition (verified against generated paths AND
 * landed handlers): suspend/resume (`POST .../suspend|resume`, empty
 * body), extend (`{extend_days?, expires_at?}`), traffic adjust
 * (`{delta_bytes?, reset_used?}`), status (`GET .../status` →
 * RouteNodeStatusResponse[]), and batch create (`POST /routes/batch`,
 * `{mode, items}`) ALL exist — no seam fallback needed for them.
 */

export type Protocol = 'tcp' | 'udp' | 'tcp_udp';
export type MatcherType = 'port' | 'tls_sni';
export type PortMapMode = 'one_to_one' | 'many_to_one';
export type TunnelDirection = 'forward' | 'reverse';
export type DnsPolicy = 'prefer_v4' | 'prefer_v6' | 'v4_only' | 'v6_only';
export type CutoffMode = 'hard_cut' | 'graceful_drain';
export type ResetCycle = 'none' | 'monthly' | 'rolling_30d';
export type { ProxyProtoMode, OutboundProxyProto } from './proxyProtocol';
export type RouteLifecycleState = 'active' | 'suspended' | 'expired_suspended' | 'quota_exceeded' | 'suspended_extension';
export type SyncState = 'pending' | 'received' | 'bound' | 'synced' | 'failed';
export type BatchMode = 'atomic' | 'best_effort';
export type BucketType = 'minute' | 'hour' | 'day';
export type { NodeGroupMemberDto, NodeGroupMultiplierMode, NodeOrigin } from '../nodes/dto';

/** Read model. An existing assignment may be visible without being writable. */
export interface HopDto {
  hop_index: number;
  node_id: string;
  scheme: string;
  endpoint: string;
  via_endpoint: string;
  server_name: string;
  pinned_spki_sha256: string;
  origin: NodeOrigin;
  grant_id?: string;
}

export type HopView = HopDto;
export type HopWrite = Omit<HopDto, 'origin' | 'grant_id'> & { origin: 'local' };

/** Mirror of backend `TargetDto`. */
export interface TargetDto {
  host: string;
  port: number;
  weight: number;
  dns_policy?: DnsPolicy | null;
  allow_private_lan: boolean;
}

/** Mirror of backend `GuardDto` (0 = unset for the numeric caps). */
export interface GuardDto {
  block_port_25: boolean;
  block_ssrf_private: boolean;
  src_allow_cidrs: string[];
  src_deny_cidrs: string[];
  require_tls: boolean;
  block_plain_http: boolean;
  reject_empty_sni?: boolean;
  allow_http_websocket?: boolean;
  peek_timeout_ms: number;
  max_concurrent_conns: number;
  max_concurrent_per_ip: number;
  sni_whitelist: string[];
  sni_blacklist: string[];
  block_http_bittorrent: boolean;
}

/** Mirror of backend `RateLimitDto` (0 = unset). */
export interface RateLimitDto {
  default_rate_bps: number;
  burst_bytes: number;
  max_conns: number;
}

/** Mirror of backend `RouteCreateRequest` (`dto/route.rs`), field-for-field. */
export interface RouteCreateRequest {
  workspace_id: string;
  ingress_group_id?: string;
  pinned_ingress_node_id?: string;
  external_ref?: string;
  metadata?: unknown;
  remark: string;
  tags: string[];
  sort_order: number;
  protocol: Protocol;
  matcher_type: MatcherType;
  matcher_value: string;
  port_map_mode: PortMapMode;
  direction: TunnelDirection;
  hops: HopWrite[];
  targets: TargetDto[];
  dns_policy: DnsPolicy;
  listen_ip_override?: string;
  egress_bind_ip_override?: string;
  tcp_idle_timeout_secs?: number;
  udp_idle_timeout_secs?: number;
  inbound_proxy_protocol: ProxyProtoMode;
  outbound_proxy_protocol: OutboundProxyProto;
  trusted_proxies: string[];
  guard: GuardDto;
  rate_limit: RateLimitDto;
  cutoff_mode_override?: CutoffMode;
  multiplier_override_bps?: number;
  confirm_free_rate?: boolean;
  traffic_limit_bytes?: number;
  traffic_reset_cycle: ResetCycle;
  traffic_alert_pct?: number;
  bandwidth_up_bps?: number;
  bandwidth_down_bps?: number;
  max_concurrent_conns_override?: number;
  max_concurrent_per_ip_override?: number;
  expires_at?: string;
  listen_port_start: number;
  listen_port_end: number;
}

/** Mirror of backend `RouteUpdateRequest`: every field optional, no `workspace_id`. */
type EditableFields = Omit<RouteCreateRequest, 'workspace_id'>;
export type RouteUpdateRequest = {
  [K in keyof EditableFields]?: EditableFields[K] | (
    K extends 'ingress_group_id' ? never : undefined extends EditableFields[K] ? null : never
  )
} & {
  expected_config_revision?: string;
};

export type RouteManagement = components['schemas']['RouteResponse']['management'];

/** Mirror of backend `RouteResponse`. */
export interface RouteResponse extends Omit<RouteCreateRequest, 'confirm_free_rate' | 'hops'> {
  readonly management?: RouteManagement;
  ingress_public_addrs?: string[];
  id: string;
  config_revision?: string;
  lifecycle_state: RouteLifecycleState;
  traffic_used_bytes: number;
  traffic_reset_at?: string | null;
  hops: HopView[];
}

/** Mirror of backend `RouteNodeStatusResponse`. */
export interface RouteNodeStatusResponse {
  route_id: string;
  node_id: string;
  state: SyncState;
  last_error?: string | null;
  applied_version: number;
  reported_version?: number;
  desired_version?: number;
  config_revision?: string;
  updated_at: string;
  actual_listen_port?: number | null;
}

/** Mirror of backend `TrafficAdjustRequest` (≥1 field required server-side). */
export interface TrafficAdjustRequest {
  delta_bytes?: number;
  reset_used?: boolean;
}

/** Mirror of backend `RouteExtendRequest`. */
export interface RouteExtendRequest {
  extend_days?: number;
  expires_at?: string;
}

/** Mirror of backend `BatchRoutesRequest` / `BatchRoutesResponse` / per-item result. */
export interface BatchRoutesRequest {
  mode: BatchMode;
  items: RouteCreateRequest[];
}
export interface BatchRouteItemResult {
  index: number;
  route_id?: string | null;
  ok: boolean;
  error?: ApiErrorBody | null;
}
export interface BatchRoutesResponse {
  mode: BatchMode;
  results: BatchRouteItemResult[];
}

export type { PageQuery, PageResponse } from '../../api/request';

/** Route list query: landed `RouteListQuery` = PageQuery + optional workspace filter. */
export type RouteFilters = { protocol?: Protocol; lifecycle_state?: RouteLifecycleState };
export interface RouteListQuery extends PageQuery, RouteFilters {
  workspace_id?: string;
}

/** Mirror of backend `TrafficRollupResponse` (`dto/billing.rs`). */
export interface TrafficRollupResponse {
  route_id: string;
  bucket_type: BucketType;
  bucket_start: string;
  raw_in_bytes: number;
  raw_out_bytes: number;
  wire_bytes: number;
  billed_bytes: number;
}

/** Mirror of backend `NodeGroupResponse` (`dto/node.rs`); `public_addrs` is untyped server-side. */
export interface NodeGroupResponse {
  id: string;
  name: string;
  role: string;
  public_addrs?: unknown;
  billing_direction: string;
  multiplier_mode: NodeGroupMultiplierMode;
  multiplier_bps: number;
  overhead_factor_bps: number;
  allow_private_targets: boolean;
}

/** Mirror of backend `NodeResponse` (`dto/node.rs`), pointer fields only. */
export interface NodeResponse {
  id: string;
  name: string;
  status: string;
  expires_at?: string | null;
  origin?: NodeOrigin;
  peer_grant_id?: string | null;
  tunnel_endpoint?: JsonValue;
  ed25519_pubkey?: string;
  public_addrs?: unknown;
  billing_timezone: string;
}

export function listRoutes(query: RouteListQuery, signal?: AbortSignal): Promise<PageResponse<RouteResponse>> {
  return getWithQuery('/api/v1/routes', { ...query }, signal);
}
export function getRoute(id: string): Promise<RouteResponse> {
  return apiRequest('GET', `/api/v1/routes/${id}`, undefined);
}
export type RoutePreviewResponse = components['schemas']['RoutePreviewResponse'];

export function previewCreateRoute(body: RouteCreateRequest): Promise<RoutePreviewResponse> {
  return apiRequest('POST', '/api/v1/routes/preview', { body });
}
export function previewUpdateRoute(id: string, body: RouteUpdateRequest): Promise<RoutePreviewResponse> {
  return apiRequest('POST', `/api/v1/routes/${encodeURIComponent(id)}/preview`, { body });
}
export function createRoute(body: RouteCreateRequest): Promise<RouteResponse> {
  return apiRequest('POST', '/api/v1/routes', { body });
}
export function updateRoute(id: string, body: RouteUpdateRequest): Promise<RouteResponse> {
  return apiRequest('PUT', `/api/v1/routes/${id}`, { body });
}
export function deleteRoute(id: string): Promise<unknown> {
  return apiRequest('DELETE', `/api/v1/routes/${id}`, undefined);
}
export function suspendRoute(id: string): Promise<RouteResponse> {
  return apiRequest('POST', `/api/v1/routes/${id}/suspend`, { body: {} });
}
export function resumeRoute(id: string): Promise<RouteResponse> {
  return apiRequest('POST', `/api/v1/routes/${id}/resume`, { body: {} });
}
export function adjustRouteTraffic(id: string, body: TrafficAdjustRequest): Promise<RouteResponse> {
  return apiRequest('POST', `/api/v1/routes/${id}/traffic/adjust`, { body });
}
export function extendRoute(id: string, body: RouteExtendRequest): Promise<RouteResponse> {
  return apiRequest('POST', `/api/v1/routes/${id}/extend`, { body });
}
export function getRouteStatus(id: string): Promise<RouteNodeStatusResponse[]> {
  return apiRequest('GET', `/api/v1/routes/${id}/status`, undefined);
}
export function batchCreateRoutes(body: BatchRoutesRequest): Promise<BatchRoutesResponse> {
  return apiRequest('POST', '/api/v1/routes/batch', { body });
}
export function listRouteRollups(routeId: string, query: { bucket_type?: BucketType; page?: number; per_page?: number; from?: string; to?: string }): Promise<PageResponse<TrafficRollupResponse>> {
  return getWithQuery(`/api/v1/traffic/routes/${routeId}/rollups`, { ...query });
}
export function listGroups(query: PageQuery = {}): Promise<PageResponse<NodeGroupResponse>> {
  return getWithQuery('/api/v1/node-groups', { per_page: 200, ...query });
}
export function listRouteNodes(signal?: AbortSignal): Promise<PageResponse<NodeResponse>> {
  return inventoryPages(page => listNodes({ page }), MAX_NODES, signal);
}
export function listNodes(query: PageQuery = {}): Promise<PageResponse<NodeResponse>> {
  return getWithQuery('/api/v1/nodes', { per_page: 200, ...query });
}

export {
  listGrants, listPolicies, createGrant, createPolicy, adjustGrant, extendGrant, resetGrant,
  type QuotaGrantResponse, type QuotaPolicyResponse, type QuotaGrantCreateRequest,
  type QuotaPolicyCreateRequest, type QuotaGrantAdjustRequest, type QuotaGrantExtendRequest,
} from './quotaLifecycle';

/** `GET /node-groups/{id}/members` — resolves hop-node → group factors client-side (B2). */
export function listGroupMembers(groupId: string): Promise<NodeGroupMemberDto[]> {
  return apiRequest('GET', `/api/v1/node-groups/${groupId}/members`, undefined);
}

/** Fetch members for every group (one request per group; lists are small). */
export async function fetchAllGroupMembers(groups: readonly NodeGroupResponse[]): Promise<NodeGroupMemberDto[]> {
  return membershipRows(groups, id => listGroupMembers(id).catch(() => [] as NodeGroupMemberDto[]));
}
