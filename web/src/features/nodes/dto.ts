import type { NodeBillingDirection, OverLimitAction } from './schemas';

/**
 * Wire DTO mirrors for nodes/groups (landed `dto/node.rs`,
 * `dto/billing.rs`, `dto/envelope.rs`). `generated.ts` pins the
 * paths but leaves bodies untyped, so these mirrors are the seam —
 * replace with generated types after a future `generate:api`.
 * `JsonValue` mirrors serde_json `Value` (`listen_ips`, etc.).
 */

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

export type NodeStatus = 'online' | 'offline' | 'drain' | 'paused_quota';
export type NodeOrigin = 'local' | 'peer';
export type NodeGroupRole = 'ingress' | 'egress' | 'relay' | 'hybrid';
export type NodeGroupBillingDirection = 'both_sum' | 'max_inout' | 'egress_only';
export type NodeGroupMultiplierMode = 'ingress_only' | 'sum' | 'product';

export type { PageQuery, PageResponse } from '../../api/request';

export interface NodeResponse {
  id: string;
  origin: NodeOrigin;
  peer_grant_id?: string | null;
  name: string;
  status: NodeStatus;
  port_pool_spec: string;
  reserved_ports: string;
  nat_port_map?: JsonValue | null;
  listen_ips: JsonValue;
  public_addrs: JsonValue;
  tunnel_endpoint: JsonValue;
  ed25519_pubkey: string;
  monthly_traffic_limit_bytes?: number | null;
  billing_reset_day: number;
  billing_timezone: string;
  node_billing_direction: NodeBillingDirection;
  over_limit_action: OverLimitAction;
  provider?: string | null;
  expires_at?: string | null;
  max_offline_secs?: number | null;
  config_version: number;
}

export interface NodeCreateRequest {
  name: string;
  port_pool_spec?: string;
  reserved_ports?: string;
  nat_port_map?: JsonValue;
  listen_ips: JsonValue;
  public_addrs: JsonValue;
  tunnel_endpoint: JsonValue;
  ed25519_pubkey: string;
  monthly_traffic_limit_bytes?: number;
  billing_reset_day?: number;
  billing_timezone?: string;
  node_billing_direction: NodeBillingDirection;
  over_limit_action: OverLimitAction;
  provider?: string;
  expires_at?: string;
  max_offline_secs?: number;
}

export type NodeUpdateRequest = Partial<Omit<NodeCreateRequest,
  'monthly_traffic_limit_bytes' | 'provider' | 'expires_at' | 'max_offline_secs'>> & {
  monthly_traffic_limit_bytes?: number | null;
  provider?: string | null;
  expires_at?: string | null;
  max_offline_secs?: number | null;
  status?: NodeStatus;
}

export interface NodeGroupResponse {
  id: string;
  name: string;
  role: NodeGroupRole;
  public_addrs?: JsonValue | null;
  billing_direction: NodeGroupBillingDirection;
  multiplier_mode: NodeGroupMultiplierMode;
  multiplier_bps: number;
  overhead_factor_bps: number;
  allow_private_targets: boolean;
}

export interface NodeGroupCreateRequest {
  name: string;
  role: NodeGroupRole;
  public_addrs?: JsonValue;
  billing_direction: NodeGroupBillingDirection;
  multiplier_mode: NodeGroupMultiplierMode;
  multiplier_bps: number;
  confirm_free_rate?: boolean;
  overhead_factor_bps?: number;
  allow_private_targets?: boolean;
}

export type NodeGroupUpdateRequest = Partial<NodeGroupCreateRequest>;

export interface NodeGroupMemberDto {
  group_id: string;
  node_id: string;
  weight: number;
  priority: number;
  is_backup: boolean;
}

/** Display-once secret payload; callers must never cache/persist it. */
export interface EnrollTokenResponse {
  token: string;
  expires_at: string;
  install_command: string;
}

export interface NodeTrafficRollupResponse {
  node_id: string;
  bucket_type: string;
  bucket_start: string;
  nic_rx_bytes: number;
  nic_tx_bytes: number;
  counted_quota_bytes: number;
}

export interface RollupQuery {
  bucket_type?: string;
  from?: string;
  to?: string;
  page?: number;
  per_page?: number;
}
