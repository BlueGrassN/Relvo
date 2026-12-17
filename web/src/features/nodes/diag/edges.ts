import { inventoryPages, membershipRows } from '../../routes/console/inventory';
import {
  getRouteStatus, listGroupMembers, listRouteNodes, listRoutes,
  type HopDto, type NodeResponse, type RouteResponse,
} from '../../routes/routesApi';
import { isUuid } from './forms';

type Node = Pick<NodeResponse, 'id' | 'name'>;
export interface Edge {
  source: Node;
  target: Node;
  endpoint: string;
  scheme: 'tls' | 'wss';
  key: string;
}

function transport(hop: HopDto) {
  return hop.scheme === 'tls' || hop.scheme === 'wss' ? hop.scheme : null;
}

function nativeRoute(rule: RouteResponse) {
  const ids = new Set(rule.hops.map(h => h.node_id));
  return rule.lifecycle_state === 'active' && rule.direction === 'forward'
    && (rule.protocol === 'tcp' || rule.protocol === 'udp') && rule.targets.length === 1
    && rule.hops.length > 0 && rule.hops.length <= 3 && ids.size === rule.hops.length
    && rule.hops.every((hop, index) =>
      hop.hop_index === index && isUuid(hop.node_id) && hop.origin === 'local'
      && !hop.grant_id && !hop.proof && !hop.tunnel_credential && transport(hop)
      && hop.endpoint && hop.endpoint.length <= 512 && !/\s/.test(hop.endpoint));
}

/** Derive directed neighbours only. An assigned relay can measure its next leg
 * even when the ingress is offline. Control-plane authorization remains mandatory. */
export function routeEdges(rule: RouteResponse, nodes: ReadonlyMap<string, NodeResponse>, members: readonly string[]) {
  if (!nativeRoute(rule)) return [];
  const sources = rule.pinned_ingress_node_id ? [rule.pinned_ingress_node_id] : members;
  const edges: Edge[] = [];
  const local = (node?: NodeResponse): node is NodeResponse =>
    node?.origin === 'local' && !node.peer_grant_id && node.status === 'online';
  for (const [i, hop] of rule.hops.entries()) {
    const target = nodes.get(hop.node_id);
    const scheme = transport(hop);
    if (!local(target) || !scheme) continue;
    const previous = rule.hops[i - 1];
    for (const id of previous ? [previous.node_id] : sources) {
      if (!previous && rule.hops.some(h => h.node_id === id)) continue;
      const source = nodes.get(id);
      if (!local(source)) continue;
      const key = JSON.stringify([id, target.id, scheme, hop.endpoint]);
      edges.push({
        source: { id, name: source.name }, target: { id: target.id, name: target.name },
        endpoint: hop.endpoint, scheme, key,
      });
    }
  }
  return edges;
}

/** Reused tunnels often have many rules. Check synchronization once per
 * distinct path, trying another rule only for edges still missing evidence. */
export async function loadEdges(workspace: string, signal: AbortSignal): Promise<Edge[]> {
  const [inventory, rules] = await Promise.all([
    listRouteNodes(signal),
    inventoryPages(page => listRoutes({ page, per_page: 200, workspace_id: workspace }, signal), 10_000, signal),
  ]);
  signal.throwIfAborted();
  const nodes = new Map(inventory.items.map(n => [n.id, n]));
  const routes = rules.items.filter(r => r.workspace_id === workspace && nativeRoute(r));
  const groups = new Set(routes.flatMap(r =>
    !r.pinned_ingress_node_id && r.ingress_group_id ? [r.ingress_group_id] : []));
  const members = new Map<string, string[]>();
  const live = () => !signal.aborted;
  await membershipRows([...groups].map(id => ({ id })), async id => {
    const list = await listGroupMembers(id);
    members.set(id, list.filter(m => m.group_id === id).map(m => m.node_id));
    return [];
  }, live);
  signal.throwIfAborted();
  const paths = new Map<string, { edges: Edge[]; rules: string[] }>();
  for (const rule of routes) {
    const edges = routeEdges(rule, nodes, members.get(rule.ingress_group_id ?? '') ?? []);
    if (!edges.length) continue;
    const key = JSON.stringify(edges.map(e => e.key));
    const path = paths.get(key) ?? { edges, rules: [] };
    path.rules.push(rule.id);
    paths.set(key, path);
  }
  const result = new Map<string, Edge>();
  await membershipRows([...paths.keys()].map(id => ({ id })), async id => {
    const path = paths.get(id);
    if (!path) return [];
    for (const rule of path.rules) {
      signal.throwIfAborted();
      const candidates = path.edges.filter(edge => !result.has(edge.key));
      if (!candidates.length) break;
      const rows = await getRouteStatus(rule);
      const synced = new Set(rows.filter(row =>
        row.route_id === rule && row.state === 'synced' && row.applied_version > 0).map(row => row.node_id));
      for (const edge of candidates) {
        if (synced.has(edge.source.id) && synced.has(edge.target.id)) result.set(edge.key, edge);
      }
    }
    return [];
  }, live);
  signal.throwIfAborted();
  return [...result.values()].sort((a, b) => a.source.name.localeCompare(b.source.name)
    || a.target.name.localeCompare(b.target.name) || a.key.localeCompare(b.key));
}
