import { isApiClientError, type ClientErrorCode } from '../../api/client';
import { apiRequest, getWithQuery } from '../../api/request';
import type {
  EnrollTokenResponse,
  NodeCreateRequest,
  NodeGroupCreateRequest,
  NodeGroupMemberDto,
  NodeGroupResponse,
  NodeGroupUpdateRequest,
  NodeResponse,
  NodeTrafficRollupResponse,
  NodeUpdateRequest,
  PageQuery,
  PageResponse,
  RollupQuery,
} from './dto';

export type * from './dto';

/**
 * Nodes/groups wire adapter — the ONLY file in this feature that
 * calls node endpoints. Landed `generated.ts` pins the REST paths
 * (`/api/v1/nodes…`, `/api/v1/node-groups…`,
 * `/api/v1/traffic/nodes/{node_id}/rollups`) but leaves bodies
 * untyped. The shared request adapter handles the wire cast.
 * DTO mirrors live in `./dto`.
 * CSRF is handled by the landed client middleware.
 */

const enc = encodeURIComponent;

/* Nodes */

export function listNodes(query: PageQuery): Promise<PageResponse<NodeResponse>> {
  return getWithQuery('/api/v1/nodes', query);
}

export function createNode(body: NodeCreateRequest): Promise<NodeResponse> {
  return apiRequest('POST', '/api/v1/nodes', { body });
}

export function getNode(id: string): Promise<NodeResponse> {
  return apiRequest('GET', `/api/v1/nodes/${enc(id)}`);
}

export function updateNode(id: string, body: NodeUpdateRequest): Promise<NodeResponse> {
  return apiRequest('PATCH', `/api/v1/nodes/${enc(id)}`, { body });
}

/** 204 No Content on success (landed handler returns bare status). */
export function deleteNode(id: string): Promise<void> {
  return apiRequest('DELETE', `/api/v1/nodes/${enc(id)}`);
}

/** Landed `POST /nodes/{id}/drain` (empty body accepted). */
export function drainNode(id: string): Promise<NodeResponse> {
  return apiRequest('POST', `/api/v1/nodes/${enc(id)}/drain`, { body: {} });
}

/** Landed `POST /nodes/{id}/resume` → status `offline`. */
export function resumeNode(id: string): Promise<NodeResponse> {
  return apiRequest('POST', `/api/v1/nodes/${enc(id)}/resume`, undefined);
}

export function issueEnrollToken(id: string, ttlSecs?: number): Promise<EnrollTokenResponse> {
  return apiRequest('POST', `/api/v1/nodes/${enc(id)}/enroll-token`, {
    body: ttlSecs === undefined ? {} : { ttl_secs: ttlSecs },
  });
}

export interface NodeUserRate {
  upload_bps: number;
  download_bps: number;
}

function userRateUrl(nodeId: string, userId: string) {
  return `/api/v1/nodes/${enc(nodeId)}/user-rates/${enc(userId)}`;
}

export function getUserRate(nodeId: string, userId: string): Promise<NodeUserRate> {
  return apiRequest('GET', userRateUrl(nodeId, userId));
}

export function setUserRate(nodeId: string, userId: string, body: NodeUserRate): Promise<NodeUserRate> {
  return apiRequest('PUT', userRateUrl(nodeId, userId), { body });
}

/* Groups */

export function listGroups(query: PageQuery): Promise<PageResponse<NodeGroupResponse>> {
  return getWithQuery('/api/v1/node-groups', query);
}

export function createGroup(body: NodeGroupCreateRequest): Promise<NodeGroupResponse> {
  return apiRequest('POST', '/api/v1/node-groups', { body });
}

export function updateGroup(id: string, body: NodeGroupUpdateRequest): Promise<NodeGroupResponse> {
  return apiRequest('PATCH', `/api/v1/node-groups/${enc(id)}`, { body });
}

export function deleteGroup(id: string): Promise<void> {
  return apiRequest('DELETE', `/api/v1/node-groups/${enc(id)}`);
}

export function listMembers(groupId: string): Promise<NodeGroupMemberDto[]> {
  return apiRequest('GET', `/api/v1/node-groups/${enc(groupId)}/members`);
}

export function replaceMembers(
  groupId: string,
  members: NodeGroupMemberDto[],
): Promise<NodeGroupMemberDto[]> {
  return apiRequest('PUT', `/api/v1/node-groups/${enc(groupId)}/members`, { body: { members } });
}

export function removeMember(groupId: string, nodeId: string): Promise<void> {
  return apiRequest('DELETE', `/api/v1/node-groups/${enc(groupId)}/members/${enc(nodeId)}`);
}

/* Traffic rollups (landed path) */

export function listNodeRollups(
  nodeId: string,
  query: RollupQuery,
): Promise<PageResponse<NodeTrafficRollupResponse>> {
  return getWithQuery(`/api/v1/traffic/nodes/${enc(nodeId)}/rollups`, query);
}

/* Pure form builders + display helpers live in ./builders (re-exported). */
export {
  buildGroupCreate,
  buildGroupUpdate,
  buildNodeCreate,
  buildNodeUpdate,
  isSingleObjectTunnel,
  stringArrayValue,
  summarizeTunnelEndpoint,
  tunnelParts,
} from './builders';


/* Error mapping (localized by code; server English never primary) */

const ERROR_KEYS: Partial<Record<ClientErrorCode, string>> = {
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
  // Fail-closed: never render a paid-lock; treat like forbidden.
  INTERNAL_ERROR: 'errors.internalError',
  NETWORK_ERROR: 'errors.network',
};

/** `nodes`-namespace message key for any thrown error. */
export function nodeErrorKey(error: unknown): string {
  if (!isApiClientError(error)) return 'errors.generic';
  if (error.code === 'QUOTA_EXCEEDED' && error.params.reason === 'port_pool_exhausted') return 'setup.noPorts';
  if (error.code === 'CONFLICT' && error.params.field === 'port_pool_spec') return 'setup.portConflict';
  if (error.code === 'VALIDATION_FAILED' && error.params.field === 'tunnel_endpoint') return 'setup.addressError';
  return ERROR_KEYS[error.code] ?? 'errors.generic';
}

/** Backend `params.field` of a `VALIDATION_FAILED`, when present. */
export function serverFieldOf(error: unknown): string | undefined {
  if (!isApiClientError(error)) return undefined;
  if (error.code === 'QUOTA_EXCEEDED' && error.params.reason === 'port_pool_exhausted') return 'port_pool_spec';
  const field = error.params['field'];
  return typeof field === 'string' && field !== '' ? field : undefined;
}
