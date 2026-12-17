import { apiRequest, type PageResponse } from '../../api/request';

/**
 * Typed requests for public status and announcements.
 *
 * Types come from `crates/relvo-panel-core/src/dto/ops.rs`
 * (`PublicStatusResponse`, `Announcement*`, counts). The handlers are
 * `routes/status_page.rs` (`GET /api/v1/status-page`, unauthenticated,
 * sanitized, `Cache-Control: max-age=30`), `routes/announcements.rs`
 * (`GET|POST /api/v1/announcements`, `GET|PUT|PATCH|DELETE
 * /api/v1/announcements/{id}`; list is a `PageResponse`, pinned-first,
 * active-window + tenant-scoped server-side; CRUD is admin-only).
 *
 * Generated paths cover status, announcements, batch operations and
 * `/routes/export-port-table`. The shared request adapter supplies the
 * body types that the generated operations omit.
 */

/** Public status poll interval (server advertises `max-age=30`). */
export const STATUS_POLL_INTERVAL_MS = 30_000;

/** Mirror of backend `NodeStatusCounts` (`dto/ops.rs`). */
export interface NodeStatusCounts {
  total: number;
  online: number;
  offline: number;
  drain: number;
  paused_quota: number;
}

/** Mirror of backend `RouteStatusCounts` (`dto/ops.rs`). */
export interface RouteStatusCounts {
  total: number;
  active: number;
  suspended: number;
  expired_suspended: number;
  quota_exceeded: number;
  suspended_pro: number;
}

/** Mirror of backend `SyncStatusCounts` (`dto/ops.rs`). */
export interface SyncStatusCounts {
  total: number;
  synced: number;
  pending: number;
  failed: number;
}

/**
 * Mirror of backend `PublicNodeStatus` (`dto/ops.rs`): name/status/
 * updated only — structurally carries no ids, addresses, or ports.
 */
export interface PublicNodeStatus {
  name: string;
  status: string;
  updated_at?: string | null;
}

/** Mirror of backend `PublicStatusResponse` (`dto/ops.rs`). */
export interface PublicStatusResponse {
  generated_at: string;
  node_counts: NodeStatusCounts;
  route_counts: RouteStatusCounts;
  sync_counts: SyncStatusCounts;
  nodes: PublicNodeStatus[];
}

export type AnnouncementSeverity = 'info' | 'warning' | 'critical';

/** Mirror of backend `AnnouncementResponse` (`dto/ops.rs`). */
export interface AnnouncementResponse {
  id: string;
  workspace_id?: string | null;
  title: string;
  body: string;
  severity: AnnouncementSeverity;
  pinned: boolean;
  publish_at: string;
  expires_at?: string | null;
  created_by?: string | null;
  created_at: string;
  updated_at: string;
}

/** Mirror of backend `AnnouncementCreateRequest` (`dto/ops.rs`); `workspace_id` omitted = global. */
export interface AnnouncementCreateRequest {
  title: string;
  body: string;
  severity?: AnnouncementSeverity;
  pinned?: boolean;
  publish_at?: string;
  expires_at?: string | null;
}

/**
 * Mirror of backend `AnnouncementUpdateRequest` (`dto/ops.rs`):
 * absent = unchanged, explicit `null` on `expires_at` clears it.
 */
export type AnnouncementUpdateRequest = Partial<AnnouncementCreateRequest>;

/** `GET /api/v1/status-page` — unauthenticated sanitized aggregates. */
export function fetchPublicStatus(): Promise<PublicStatusResponse> {
  return apiRequest('GET', '/api/v1/status-page');
}

export interface AnnouncementListQuery {
  page?: number;
  per_page?: number;
  q?: string;
  include_inactive?: boolean;
}

/**
 * `GET /api/v1/announcements` — authenticated subjects only (401 when
 * logged out); server returns pinned-first active window.
 */
export function listAnnouncements(
  query: AnnouncementListQuery = {},
): Promise<PageResponse<AnnouncementResponse>> {
  return apiRequest('GET', '/api/v1/announcements', { params: { query } });
}

/** `POST /api/v1/announcements` (admin only; server enforces). */
export function createAnnouncement(
  body: AnnouncementCreateRequest,
): Promise<AnnouncementResponse> {
  return apiRequest('POST', '/api/v1/announcements', { body });
}

/** `PUT /api/v1/announcements/{id}` (admin only). */
export function updateAnnouncement(
  id: string,
  body: AnnouncementUpdateRequest,
): Promise<AnnouncementResponse> {
  return apiRequest('PUT', `/api/v1/announcements/${id}`, { body });
}

/** `DELETE /api/v1/announcements/{id}` (admin only). */
export function deleteAnnouncement(id: string): Promise<unknown> {
  return apiRequest('DELETE', `/api/v1/announcements/${id}`);
}

/**
 * Stale when the payload age exceeds twice the poll interval (one
 * missed poll is tolerated; two means the feed is behind). Pure.
 */
export function isStaleStatus(
  generatedAtIso: string,
  nowMs: number,
  intervalMs: number = STATUS_POLL_INTERVAL_MS,
): boolean {
  const generated = Date.parse(generatedAtIso);
  if (Number.isNaN(generated)) return true;
  return nowMs - generated > intervalMs * 2;
}

export const statusKeys = {
  public: ['status', 'public'] as const,
  announcements: ['status', 'announcements'] as const,
};
