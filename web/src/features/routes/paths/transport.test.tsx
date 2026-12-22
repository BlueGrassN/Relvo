import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { buildCreatePayload, emptyRouteForm, routeFormFromResponse, validateRouteForm } from '../routeForm';
import type { NodeGroupResponse, NodeResponse, RouteResponse } from '../routesApi';
import { parsePaths, catalogScope } from './catalog';
import { inventoryIssue, nodeLeg, type PathInventory } from './inventory';
import { LegFields } from './PathFields';
import { pathIssue, pathPatch, reuseSelection, unchangedHops } from './selection';
import { editablePorts, listenerConfig } from '../../nodes/transport';

const id = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const address = { addr: 'exit.example', port: 8443 };
const socket = { scheme: 'stream', addr: 'exit.example', port: 4433 };
const transports = [{ scheme: 'stream', label: 'Private stream', carrier: 'UDP' as const }];
const entry: NodeResponse = { id: id(1), name: 'Entry', status: 'online', origin: 'local', billing_timezone: 'UTC', tunnel_endpoint: address };
const exit: NodeResponse = { ...entry, id: id(2), name: 'Exit', tunnel_endpoint: { ...address, tunnel_listens: [socket] } };
const group = (n: number, role: string): NodeGroupResponse => ({
  id: id(n), name: role, role, billing_direction: 'both', multiplier_mode: 'ingress_only',
  multiplier_bps: 10000, overhead_factor_bps: 10000, allow_private_targets: false,
});
const inventory: PathInventory = {
  transports, userId: id(7), nodes: [entry, exit],
  groups: [group(101, 'ingress'), group(102, 'egress')],
  members: [1, 2].map(n => ({ node_id: id(n), group_id: id(n + 100) })),
};
const path = { name: 'private', group: id(101), pin: entry.id, legs: [nodeLeg(exit, 'stream')] };
const workspace = id(6);
const selection = { scope: catalogScope(inventory.userId, workspace)!, path };

describe('transport registration', () => {
  it('round-trips extension and native hops with the same scheme field', () => {
    expect(nodeLeg(exit, 'wss')).toMatchObject({ automatic: false, endpoint: '' });
    const published = { ...exit, tunnel_endpoint: { ...address, tunnel_listens: [{ ...socket, scheme: 'wss' }] } };
    const wss = { ...path, name: 'wss', legs: [nodeLeg(published, 'wss')] };
    expect(wss.legs[0]).toMatchObject({ automatic: true, endpoint: 'exit.example:4433' });
    expect(inventoryIssue(wss, inventory)).toBe('errors.changed');
    expect(inventoryIssue(wss, { ...inventory, nodes: [entry, published] })).toBeNull();
    expect(parsePaths([wss, path])).toEqual([wss, path]);
    const form = { ...emptyRouteForm(workspace), ...pathPatch(selection) };
    expect(pathIssue(form, selection, inventory)).toBeNull();
    expect(validateRouteForm(form, 'admin', undefined, null, transports)['hops.0.scheme']).toBeUndefined();
    expect(validateRouteForm(form, 'admin')['hops.0.scheme']).toBe('hopScheme');
    const saved: RouteResponse = { ...buildCreatePayload(form), id: id(5), lifecycle_state: 'active', traffic_used_bytes: 0 };
    expect(saved.hops[0]).toMatchObject({ scheme: 'stream', endpoint: 'exit.example:4433',
      server_name: '00000000000040008000000000000002.node.relvo.internal' });
    expect(saved.hops[0]).not.toHaveProperty('scheme_kind');
    const reopened = reuseSelection(saved, inventory)!;
    expect(reopened.path.legs).toEqual(path.legs);
    expect(unchangedHops(routeFormFromResponse(saved), saved)).toBe(true);
    expect(reuseSelection(saved, { ...inventory, transports: [] })).toBeNull();
    const edit = { ...reopened, exit: nodeLeg(exit) };
    const body = buildCreatePayload({ ...form, ...pathPatch(edit) });
    expect(body.hops[0]).toMatchObject({ scheme: 'tls', endpoint: 'exit.example:8443' });
    expect(body.hops[0]).not.toHaveProperty('scheme_kind');
    expect(pathIssue({ ...form, protocol: 'udp' }, selection, inventory)).toBe('errors.mode');
    expect(inventoryIssue({ ...path, legs: [{ ...path.legs[0], automatic: false }] }, inventory)).toBe('errors.listener');
  });
  it('offers only the registered single hop and catches stale metadata', () => {
    const render = (inventory: PathInventory) => renderToStaticMarkup(
      <LegFields inventory={inventory} path={{ ...path, legs: [nodeLeg(exit)] }} index={0} onChange={() => {}} />,
    );
    expect(render(inventory)).toContain('Private stream');
    expect(render({ ...inventory, transports: [] })).not.toContain('Private stream');
    for (const tunnel_endpoint of [address, { ...address, mode: 'auto_tls', tunnel_listens: [socket] },
      { ...address, tunnel_listens: [socket, socket] }, { ...address, tunnel_listens: [{ ...socket, addr: 'who@where' }] }]) {
      const stale = { ...inventory, nodes: [entry, { ...exit, tunnel_endpoint }] };
      expect(inventoryIssue(path, stale)).toBe('errors.listener');
      expect(render(stale)).not.toContain('Private stream');
    }
    const changed = { ...address, tunnel_listens: [{ ...socket, port: 4435 }] };
    expect(inventoryIssue(path, { ...inventory, nodes: [entry, { ...exit, tunnel_endpoint: changed }] })).toBe('errors.changed');
  });
  it('renders a copyable local socket on the proper address family', () => {
    const ports = editablePorts(exit.tunnel_endpoint, transports);
    expect(ports).toEqual({ stream: '4433' });
    expect(listenerConfig('exit.example', ports)).toBe('[[tunnel_listens]]\nscheme = "stream"\nlisten_addr = "0.0.0.0:4433"');
    expect(listenerConfig('2001:db8::a', ports)).toContain('[::]:4433');
    expect(editablePorts(exit.tunnel_endpoint, [])).toBeUndefined();
  });
});
