import { isApiClientError } from '../../api/client';
import { apiRequest, type PageResponse } from '../../api/request';
import {
  mapBounded,
  type BucketType,
  type NodeRollupRow,
  type QuotaGrantRow,
  type RouteRollupRow,
} from './aggregate';

/**
 * Dashboard wire adapter — the ONLY file in this feature that names
 * wire paths/fields. Mirrors the landed backend DTOs locally because
 * `generated.ts` types bodies as `content?: never` (same seam as
 * `features/auth/authApi.ts`); a future regeneration replaces these
 * mirrors without touching pages.
 *
 * Landed contracts:
 * - `GET /api/v1/nodes` → `ApiResponse<PageResponse<NodeResponse>>`
 *   (`routes/nodes/handlers.rs::list_nodes`, `dto/node.rs`)
 * - `GET /api/v1/routes` → `ApiResponse<PageResponse<RouteResponse>>`
 *   (`routes/routes.rs::list_routes`, `dto/route.rs`)
 * - `GET /api/v1/quota-grants` → `ApiResponse<PageResponse<QuotaGrantResponse>>`
 *   (`routes/quotas.rs::list_grants`)
 * - `GET /api/v1/traffic/routes/{route_id}/rollups` and
 *   `GET /api/v1/traffic/nodes/{node_id}/rollups` →
 *   `ApiResponse<PageResponse<…RollupResponse>>` with the combined
 *   `RollupListQuery {bucket_type, from, to, page, per_page}`
 *   (`routes/traffic/query.rs`, `dto/billing.rs::TrafficRollupQuery`)
 *
 * Totals are client sums over per-entity rollups.
 * Node rollups are operator-only server-side (`super_admin`).
 * DashboardPage distinguishes expected node denials from read failures.
 */

/** Mirror of the `NodeResponse` fields this feature renders (`dto/node.rs`). */
export interface NodeRow {
  id: string;
  name: string;
  status: string;
  provider?: string | null;
  city?: string;
  city_en?: string;
  country_code?: string;
  code?: string;
  latitude?: number;
  longitude?: number;
  monthly_traffic_limit_bytes?: number | null;
  billing_reset_day: number;
  billing_timezone: string;
  node_billing_direction: string;
  over_limit_action: string;
  expires_at?: string | null;
}

/** Mirror of the `RouteResponse` fields this feature renders (`dto/route.rs`). */
export interface RouteRow {
  id: string;
  remark: string;
  pinned_ingress_node_id?: string;
  protocol?: string;
  targets?: { host: string; port: number }[];
  listen_port_start?: number;
  lifecycle_state: string;
  traffic_limit_bytes?: number | null;
  traffic_used_bytes: number;
  traffic_alert_pct?: number | null;
  expires_at?: string | null;
}

export type QuotaGrant = QuotaGrantRow;

export type { PageResponse } from '../../api/request';

/**
 * Follow `PageResponse` pagination until `total` items are collected
 * (server cap is 200/page, `dto/envelope.rs::MAX_PER_PAGE`). The
 * page cap bounds pathological panels; truncated totals are the
 * caller's "page-scoped" footnote case in DashboardPage.
 */
export async function fetchAllPages<T>(
  url: string,
  query: Record<string, unknown> = {},
  perPage = 200,
  maxPages = 10,
): Promise<{ items: T[]; total: number }> {
  const items: T[] = [];
  let total = 0;
  for (let page = 1; page <= maxPages; page += 1) {
    const data = await apiRequest<PageResponse<T>>('GET', url, {
      params: { query: { ...query, page, per_page: perPage } },
    });
    total = data.total;
    items.push(...data.items);
    if (items.length >= total || data.items.length === 0) break;
  }
  return { items, total };
}

export function fetchNodesPage(page: number, perPage: number): Promise<PageResponse<NodeRow>> {
  return apiRequest('GET', '/api/v1/nodes', { params: { query: { page, per_page: perPage } } });
}

export function fetchAllNodes(): Promise<{ items: NodeRow[]; total: number }> {
  return fetchAllPages<NodeRow>('/api/v1/nodes');
}

/**
 * Routes/grants are workspace-scoped server-side: handlers authorize
 * with `query.workspace_id` as owner and deny `owner_id=None` for
 * ordinary users (403). Callers pass the session tenant
 * (`useSession().me.tenant_id`); omitting it is correct only for
 * operators whose authorizer accepts unscoped reads, and the UI
 * labels that case a global sum (quota card).
 */
function workspaceQuery(workspaceId?: string | null): Record<string, unknown> {
  return workspaceId ? { workspace_id: workspaceId } : {};
}

export function fetchAllRoutes(
  workspaceId?: string | null,
): Promise<{ items: RouteRow[]; total: number }> {
  return fetchAllPages<RouteRow>('/api/v1/routes', workspaceQuery(workspaceId));
}

export function fetchAllGrants(
  workspaceId?: string | null,
): Promise<{ items: QuotaGrant[]; total: number }> {
  return fetchAllPages<QuotaGrant>('/api/v1/quota-grants', workspaceQuery(workspaceId));
}

export interface RollupQueryParams {
  bucketType: BucketType;
  from: string;
  to: string;
}

/** Half the fan-out bound: rollup totals cover at most this many routes/nodes. */
export const MAX_ROLLUP_FANOUT = 100;

export function fetchRouteRollups(
  routeId: string,
  params: RollupQueryParams,
): Promise<RouteRollupRow[]> {
  return fetchAllPages<RouteRollupRow>(
    `/api/v1/traffic/routes/${routeId}/rollups`,
    { bucket_type: params.bucketType, from: params.from, to: params.to },
  ).then((r) => r.items);
}

export function fetchNodeRollups(
  nodeId: string,
  params: RollupQueryParams,
): Promise<NodeRollupRow[]> {
  return fetchAllPages<NodeRollupRow>(
    `/api/v1/traffic/nodes/${nodeId}/rollups`,
    { bucket_type: params.bucketType, from: params.from, to: params.to },
  ).then((r) => r.items);
}

export interface AggregatedRollups {
  routeRows: RouteRollupRow[];
  nodeRows: NodeRollupRow[];
  /** Routes beyond {@link MAX_ROLLUP_FANOUT} that were NOT fetched (totals exclude them). */
  truncatedRoutes: number;
  /** Nodes beyond {@link MAX_ROLLUP_FANOUT} that were NOT fetched. */
  truncatedNodes: number;
  /** Actual per-entity attempts after applying the fan-out cap. */
  attemptedRoutes: number;
  attemptedNodes: number;
  failedRoutes: number;
  failedNodes: number;
  /** Subset of failedNodes that returned typed 403/FORBIDDEN. */
  forbiddenNodes: number;
  /** All failed reads, including the forbidden node reads. */
  failedEntities: number;
}

/** Max rollup requests in flight during aggregation (bounded fan-out). */
export const ROLLUP_CONCURRENCY = 10;

/**
 * Fetch per-entity rollups for the given ids (bounded count +
 * bounded concurrency) and flatten. A failed read contributes no
 * rows; coverage counts distinguish failure from a successful empty
 * response. The caller decides whether a node denial was expected.
 */
export async function fetchAggregatedRollups(
  routeIds: readonly string[],
  nodeIds: readonly string[],
  params: RollupQueryParams,
): Promise<AggregatedRollups> {
  const fetchGroup = async <Row,>(
    ids: readonly string[],
    fetcher: (id: string, p: RollupQueryParams) => Promise<Row[]>,
    trackForbidden = false,
  ) => {
    const attemptedIds = ids.slice(0, MAX_ROLLUP_FANOUT);
    let failed = 0;
    let forbidden = 0;
    const groups = await mapBounded(
      attemptedIds, ROLLUP_CONCURRENCY, async (id): Promise<Row[]> => {
        try {
          return await fetcher(id, params);
        } catch (error) {
          failed += 1;
          if (trackForbidden && isApiClientError(error) && error.status === 403 && error.code === 'FORBIDDEN') {
            forbidden += 1;
          }
          return [];
        }
      },
    );
    return { rows: groups.flat(), attempted: attemptedIds.length, failed, forbidden };
  };
  const [routes, nodes] = await Promise.all([
    fetchGroup(routeIds, fetchRouteRollups),
    fetchGroup(nodeIds, fetchNodeRollups, true),
  ]);
  return {
    routeRows: routes.rows,
    nodeRows: nodes.rows,
    attemptedRoutes: routes.attempted,
    attemptedNodes: nodes.attempted,
    truncatedRoutes: routeIds.length - routes.attempted,
    truncatedNodes: nodeIds.length - nodes.attempted,
    failedRoutes: routes.failed,
    failedNodes: nodes.failed,
    forbiddenNodes: nodes.forbidden,
    failedEntities: routes.failed + nodes.failed,
  };
}

/** React Query keys: targeted invalidation prefixes for PanelEvents. */
export const dashboardKeys = {
  nodes: ['dashboard', 'nodes'] as const,
  routes: ['dashboard', 'routes'] as const,
  grants: ['dashboard', 'grants'] as const,
  rollups: ['dashboard', 'rollups'] as const,
  monthly: ['dashboard', 'monthly'] as const,
} as const;
