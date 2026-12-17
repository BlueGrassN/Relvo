import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { buildCreatePayload, emptyRouteForm, routeFormFromResponse, validateRouteForm } from '../routeForm';
import type { NodeGroupResponse, NodeResponse, RouteResponse } from '../routesApi';
import { parsePaths, catalogScope } from './catalog';
import { inventoryIssue, nodeLeg, type PathInventory } from './inventory';
import { LegFields } from './PathFields';
import { pathIssue, pathPatch, reuseSelection, unchangedHops } from './selection';
import { editablePorts, listenerConfig } from '../../nodes/transport';
import { billingFactors } from '../billing';
import { WeightedFields, WeightedToggle } from './WeightedFields';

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
  it('round-trips two authorized alternatives and bills one exit group', () => {
    const b = { ...exit, id: id(3), name: 'Alternate', tunnel_endpoint: { ...address, port: 8444 } };
    const pair = { ...path, name: '', legs: [nodeLeg(exit, 'weighted_tls'), nodeLeg(b, 'weighted_tls')] };
    const picked = { ...selection, path: pair };
    const next = { ...inventory, weightedExits: true, nodes: [entry, exit, b],
      members: [...inventory.members, { node_id: b.id, group_id: id(102) }].map(m => ({
        ...m, weight: m.node_id === b.id ? 300 : 100, is_backup: false,
      })) };
    const base = emptyRouteForm(workspace);
    const form = { ...base, ...pathPatch(picked), targets: [{ ...base.targets[0], host: 'target.example', port: '443' }] };
    expect(validateRouteForm(form, 'admin', undefined, null, [], true)).toEqual({});
    expect(validateRouteForm(form, 'admin')['hops.0.scheme']).toBe('hopScheme');
    expect(validateRouteForm(form, 'portal', undefined, null, [], true)['hops.1.scheme']).toBe('hopScheme');
    expect(pathIssue(form, picked, next)).toBeNull();
    expect(pathIssue({ ...form, protocol: 'udp' }, picked, next)).toBe('weightedMode');
    expect(pathIssue({ ...form, egress_bind_ip_override: '192.0.2.4' }, picked, next)).toBe('weightedMode');
    expect(inventoryIssue(pair, { ...next, weightedExits: false })).toBe('errors.mode');
    for (const invalid of [{ is_backup: true }, { weight: 0 }, { group_id: id(103) }]) {
      const members = next.members.map(m => m.node_id === b.id ? { ...m, ...invalid } : m);
      expect(inventoryIssue(pair, { ...next, members, groups: [...next.groups, group(103, 'egress')] })).toBe('weightedHint');
    }
    const saved: RouteResponse = { ...buildCreatePayload(form), id: id(5), lifecycle_state: 'active', traffic_used_bytes: 0 };
    expect(saved.hops.map(h => [h.node_id, h.scheme])).toEqual([[exit.id, 'weighted_tls'], [b.id, 'weighted_tls']]);
    expect(reuseSelection(saved, next)?.path).toEqual(pair);
    expect(unchangedHops(routeFormFromResponse(saved), saved)).toBe(true);
    expect(billingFactors(form, { ...next.groups[0], multiplier_mode: 'sum' },
      { allGroups: next.groups, members: next.members }).effectiveBps).toBe(20000);
    expect(renderToStaticMarkup(<WeightedToggle form={base} inventory={inventory} onChange={() => {}} />)).toBe('');
    expect(renderToStaticMarkup(<WeightedToggle form={base} inventory={next} onChange={() => {}} />)).toContain('rt-weighted');
    const fields = renderToStaticMarkup(<WeightedFields inventory={next} path={pair} onChange={() => {}} />);
    expect(fields).toContain('weighted-exit-0');
    expect(fields).toContain('weighted-exit-1');
  });
  it('round-trips extension and native hops with the same scheme field', () => {
    const wss = { ...path, name: 'wss', legs: [nodeLeg(exit, 'wss')] };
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
