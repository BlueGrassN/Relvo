import type { RouteHopEditor } from '../../../app/plugins';
import type { ProgressState } from './events';
import { inventoryPages, membershipRows } from '../../routes/console/inventory';
import {
  getRouteStatus, listGroupMembers, listRouteNodes, listRoutes,
  type HopDto, type NodeResponse, type RouteResponse,
} from '../../routes/routesApi';
import { NATIVE_TRANSPORTS } from '../../routes/routeValidate';
import { isUuid } from './forms';

type Node = Pick<NodeResponse, 'id' | 'name'>;
export interface Edge {
  source: Node;
  target: Node;
  endpoint: string;
  scheme: (typeof NATIVE_TRANSPORTS)[number];
  key: string;
  via: boolean;
  path?: { ruleId: string; nodes: string[]; schemes:string[] };
  observed?: (segments: ProgressState['segments']) => Pick<Edge, 'target' | 'endpoint'> | undefined;
}

function transport(hop: HopDto) {
  return NATIVE_TRANSPORTS.find(name => name === hop.scheme);
}

function nativeRoute(rule: RouteResponse, maxHops: number) {
  const ids = new Set(rule.hops.map(h => h.node_id));
  return rule.lifecycle_state === 'active' && rule.direction === 'forward'
    && (rule.protocol === 'tcp' || rule.protocol === 'udp') && rule.targets.length === 1
    && rule.hops.length > 0 && rule.hops.length <= maxHops && ids.size === rule.hops.length
    && rule.hops.every((hop, index) =>
      hop.hop_index === index && isUuid(hop.node_id) && hop.origin === 'local'
      && !hop.grant_id && !('proof' in hop) && !('tunnel_credential' in hop) && transport(hop)
      && hop.endpoint && hop.endpoint.length <= 512 && !/\s/.test(hop.endpoint));
}

/** Derive directed neighbours only. An assigned relay can measure its next leg
 * even when the ingress is offline. Control-plane authorization remains mandatory. */
export function routeEdges(rule: RouteResponse, nodes: ReadonlyMap<string, NodeResponse>, members: readonly string[], maxHops = 3) {
  if (!nativeRoute(rule, maxHops)) return [];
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
      const key = JSON.stringify([id, target.id, scheme, hop.endpoint, hop.via_endpoint, hop.server_name,
        hop.pinned_spki_sha256]);
      edges.push({
        source: { id, name: source.name }, target: { id: target.id, name: target.name },
        endpoint: hop.endpoint, scheme, key, via: Boolean(hop.via_endpoint),
      });
    }
  }
  return edges;
}

/** Only form an end-to-end candidate from one complete configured rule.
 * A run uses that rule's signed path. It never sums throughput from edge tests. */
function completeChains(rule: RouteResponse, edges: Edge[]): Edge[] {
  if (rule.hops.length < 2) return [];
  const result: Edge[] = [];
  const links = new Map(edges.map(edge => [edge.source.id, edge]));
  for (const first of edges.filter(edge => edge.target.id === rule.hops[0].node_id)) {
    const chain = [first];
    for (const hop of rule.hops.slice(1)) {
      const next = links.get(chain[chain.length - 1].target.id);
      if (!next || next.target.id !== hop.node_id) break;
      chain.push(next);
    }
    if (chain.length !== rule.hops.length) continue;
    result.push({
      source: first.source, target: chain[chain.length - 1].target,
      key: JSON.stringify(chain.map(edge => edge.key)),
      scheme: first.scheme, endpoint: [first.source.name, ...chain.map(edge => edge.target.name)].join(' → '),
      via: chain.some(edge => edge.via),
      path: { ruleId: rule.id, nodes: [first.source.id, ...chain.map(edge => edge.target.id)],
        schemes:chain.map(edge => edge.scheme) },
    });
  }
  return result;
}

export function edgeTransport(edge: Edge) {
  return (edge.path?.schemes ?? [edge.scheme]).map(name => name === 'cdn_wss' ? 'CDN-WSS' : name.toUpperCase()).join(' → ');
}

/** Reused tunnels often have many rules. Check synchronization once per
 * distinct path, trying another rule only for edges still missing evidence. */
export async function loadEdges(workspace: string, signal: AbortSignal, maxHops = 3, endToEnd = false, options?: RouteHopEditor['measurementOptions']): Promise<Edge[]> {
  const [inventory, rules] = await Promise.all([
    listRouteNodes(signal),
    inventoryPages(page => listRoutes({ page, per_page: 200, workspace_id: workspace }, signal), 10_000, signal),
  ]);
  signal.throwIfAborted();
  const nodes = new Map(inventory.items.map(n => [n.id, n]));
  const routes = rules.items.filter(r => r.workspace_id === workspace && nativeRoute(r, maxHops));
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
  const paths = new Map<string, { edges: Edge[]; rules: RouteResponse[] }>();
  for (const rule of routes) {
    const entries = rule.pinned_ingress_node_id ? [rule.pinned_ingress_node_id] : (members.get(rule.ingress_group_id ?? '') ?? []);
    let edges = options?.(rule, nodes, entries, endToEnd);
    if (edges === undefined) {
      const adjacent = routeEdges(rule, nodes, entries, maxHops);
      edges = endToEnd ? completeChains(rule, adjacent) : adjacent;
    }
    if (!edges.length) continue;
    const key = JSON.stringify(edges.map(e => e.key));
    const path = paths.get(key) ?? { edges, rules: [] };
    path.rules.push(rule);
    paths.set(key, path);
  }
  const result = new Map<string, Edge>();
  await membershipRows([...paths.keys()].map(id => ({ id })), async id => {
    const path = paths.get(id);
    if (!path) return [];
    for (const { id: rule, config_revision: revision } of path.rules) {
      signal.throwIfAborted();
      const candidates = path.edges.filter(edge => !result.has(edge.key));
      if (!candidates.length) break;
      const rows = await getRouteStatus(rule);
      const synced = new Set(rows.filter(row =>
        row.route_id === rule && row.state === 'synced' && row.applied_version > 0
        && (!revision || revision === row.config_revision)
        && (row.desired_version == null || (row.desired_version === row.applied_version
          && (row.reported_version == null || row.reported_version === row.desired_version)))).map(row => row.node_id));
      for (const edge of candidates) {
        if (synced.has(edge.source.id) && (edge.observed || synced.has(edge.target.id))
          && (!edge.path || edge.path.nodes.every(id => synced.has(id)))) {
          result.set(edge.key, edge.path ? { ...edge, path: { ...edge.path, ruleId: rule } } : edge);
        }
      }
    }
    return [];
  }, live);
  signal.throwIfAborted();
  return [...result.values()].sort((a, b) => a.source.name.localeCompare(b.source.name)
    || a.target.name.localeCompare(b.target.name) || a.key.localeCompare(b.key));
}
