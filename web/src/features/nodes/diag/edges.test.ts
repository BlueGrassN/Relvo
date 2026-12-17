import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NodeResponse, RouteResponse } from '../../routes/routesApi';
import { loadEdges, routeEdges } from './edges';

const services = vi.hoisted(() => ({
  listRouteNodes: vi.fn(), listRoutes: vi.fn(), getRouteStatus: vi.fn(), listGroupMembers: vi.fn(),
}));
vi.mock('../../routes/routesApi', () => services);
const id = (i: number) => '12345678-aaaa-4000-8000-' + String(i).padStart(12, '0');
const nodes: NodeResponse[] = [1, 2, 3, 4].map(i => ({
  id: id(i), name: 'Node ' + i, origin: 'local', status: 'online', billing_timezone: 'UTC',
}));
const index = new Map(nodes.map(n => [n.id, n]));
const rule = {
  id: id(10), workspace_id: id(20), pinned_ingress_node_id: id(1), ingress_group_id: id(7),
  lifecycle_state: 'active', direction: 'forward', protocol: 'tcp',
  targets: [{host: 'service.test', port: 443}],
  hops: [2,3].map((n, i) => ({
    hop_index: i, origin: 'local', node_id: id(n), endpoint: 'edge' + n + '.test:443',
    scheme: i === 0 ? 'wss' : 'tls',
  })),
} as RouteResponse;

describe('eligible local measurements', () => {
  it('keeps the direction, assigned ingress and signed transport of each adjacent leg', () => {
    const edges = routeEdges(rule, index, [id(4)]);
    expect(edges.map(e => [e.source.id,e.target.id,e.scheme,e.endpoint])).toEqual([
      [id(1),id(2),'wss','edge2.test:443'],[id(2),id(3),'tls','edge3.test:443'],
    ]);
    expect(routeEdges({ ...rule, pinned_ingress_node_id: undefined }, index, [id(1),id(4)])).toHaveLength(3);
  });

  it('rejects peer grants, unsafe overrides, offline nodes, inactive routes and skipped hops', () => {
    for (const change of [{origin:'peer' as const},{grant_id:id(8)},{scheme:'raw'},
      {scheme:''},{hop_index:2},{tunnel_credential:'unused'}]) {
      const hops = [{ ...rule.hops[0], ...change },rule.hops[1]];
      expect(routeEdges({...rule,hops}, index, [])).toEqual([]);
    }
    expect(routeEdges({...rule,lifecycle_state:'suspended'}, index, [])).toEqual([]);
    expect(routeEdges(rule, new Map(index).set(id(2), {...nodes[1],status:'offline'}), [])).toEqual([]);
  });

  beforeEach(() => {
    vi.clearAllMocks();
    services.listRouteNodes.mockResolvedValue({ items: nodes });
    const items = [rule,{...rule,id:id(11)},{...rule,id:id(12),workspace_id:id(30)}];
    services.listRoutes.mockResolvedValue({ items, page:1, per_page:200, total:items.length });
    services.getRouteStatus.mockImplementation(async (route: string) => nodes.map(n => ({
      route_id: route, node_id: n.id, state:'synced', applied_version:1,
    })));
  });

  it('does not fetch a status per duplicate rule or use another workspace', async () => {
    expect(await loadEdges(id(20), new AbortController().signal)).toHaveLength(2);
    expect(services.getRouteStatus).toHaveBeenCalledTimes(1);
    expect(services.listGroupMembers).not.toHaveBeenCalled();
  });

  it('requires same-rule synchronization on both ends', async () => {
    services.getRouteStatus.mockImplementation(async (route: string) => [
      {route_id:route,node_id:route === rule.id ? id(1) : id(2),state:'synced',applied_version:2},
      {route_id:route,node_id:id(3),state:'pending',applied_version:1},
    ]);
    expect(await loadEdges(id(20), new AbortController().signal)).toEqual([]);
    expect(services.getRouteStatus).toHaveBeenCalledTimes(2);
  });
});
