import { describe, expect, it } from 'vitest';
import { buildCreatePayload, emptyRouteForm } from '../routeForm';
import type { NodeGroupResponse, NodeResponse, RouteResponse } from '../routesApi';
import { certificateName } from '../paths/selection';
import { clientAddress, reuseDraft } from './routing';
import { canToggleRule, isPathWithheld, ruleManagement } from '../routeAccess';

const workspace = '11111111-1111-4111-8111-111111111111';
const group: NodeGroupResponse = {
  id: '22222222-2222-4222-8222-222222222222', name: 'Tokyo', role: 'ingress', billing_direction: 'both',
  multiplier_mode: 'ingress_only', multiplier_bps: 10_000, overhead_factor_bps: 10_000, allow_private_targets: false,
};
const entry: NodeResponse = {
  id: '33333333-3333-4333-8333-333333333333', name: 'Entry', origin: 'local', status: 'online', billing_timezone: 'UTC',
  tunnel_endpoint: { addr: 'node.example', port: 443 }, public_addrs: ['entry.example'],
};
const exit: NodeResponse = { ...entry, id: '44444444-4444-4444-8444-444444444444', name: 'Exit', tunnel_endpoint: { addr: 'exit.example', port: 443 } };
const egress = { ...group, role: 'egress', id: '55555555-5555-4555-8555-555555555555' };
const inventory = {
  userId: '66666666-6666-4666-8666-666666666666', groups: [group, egress], nodes: [entry, exit],
  members: [{ group_id: group.id, node_id: entry.id }, { group_id: egress.id, node_id: exit.id }],
};
const direct: RouteResponse = {
  ...buildCreatePayload(emptyRouteForm(workspace)), ingress_group_id: group.id,
  id: '77777777-7777-4777-8777-777777777777', lifecycle_state: 'active', traffic_used_bytes: 123,
  listen_port_start: 8100, listen_port_end: 8100,
};
const managed: RouteResponse = { ...direct, hops: [{
  hop_index: 0, node_id: exit.id, scheme: 'tls', origin: 'local', endpoint: 'exit.example:443',
  server_name: certificateName(exit.id), pinned_spki_sha256: '', via_endpoint: '',
}] };

describe('reuse an authorized rule path', () => {
  it('recognizes only a pair of explicit empty arrays and blocks reuse regardless of lifecycle', () => {
    expect(isPathWithheld({})).toBe(false);
    expect(isPathWithheld({ targets: [] })).toBe(false);
    expect(isPathWithheld({ hops: [] })).toBe(false);
    expect(isPathWithheld(direct)).toBe(false);
    expect(isPathWithheld(managed)).toBe(false);
    for (const lifecycle_state of ['suspended', 'suspended_extension', 'active'] as const) {
      const row = { ...direct, lifecycle_state, hops: [], targets: [] };
      expect(isPathWithheld(row)).toBe(true);
      expect(reuseDraft(row, workspace, inventory)).toBeNull();
    }
  });
  it('offers active direct paths and valid managed tunnels independently of the local catalog', () => {
    expect(reuseDraft(direct, workspace, inventory)).toEqual({ reuseRoute: direct });
    expect(reuseDraft(managed, workspace, inventory)?.startPath?.path.legs).toMatchObject([{ nodeId: exit.id }]);
    expect(reuseDraft({ ...managed, protocol: 'udp' }, workspace, inventory)?.startPath?.path.legs).toMatchObject([{ nodeId: exit.id }]);
  });
  it('respects server management when a path remains visible', () => {
    expect(ruleManagement(direct)).toBeUndefined();
    expect(ruleManagement({ ...direct, management: null })).toBeUndefined();
    expect(canToggleRule(direct)).toBe(true);
    for (const management of ['managed', 'released', 'unavailable'] as const) {
      const item = { ...direct, management };
      expect(ruleManagement(item)).toBe(management);
      expect(canToggleRule(item)).toBe(management === 'unavailable');
      expect(canToggleRule({ ...item, lifecycle_state: 'suspended' })).toBe(false);
      expect(reuseDraft(item, workspace, inventory)).toBeNull();
    }
    expect(ruleManagement({ hops: [], targets: [] })).toBe('managed');
  });
  it('rejects foreign workspaces, incompatible modes and stale inventory instead of downgrading to direct', () => {
    expect(reuseDraft(direct, 'other', inventory)).toBeNull();
    expect(reuseDraft(direct, workspace, { ...inventory, userId: undefined })).toBeNull();
    expect(reuseDraft({ ...direct, lifecycle_state: 'suspended' }, workspace, inventory)).toBeNull();
    expect(reuseDraft({ ...direct, pinned_ingress_node_id: exit.id }, workspace, inventory)).toBeNull();
    expect(reuseDraft({ ...managed, protocol: 'tcp_udp' }, workspace, inventory)).toBeNull();
    expect(reuseDraft(managed, workspace, { ...inventory, members: [] })).toBeNull();
    expect(reuseDraft({ ...managed, hops: [{ ...managed.hops[0], grant_id: entry.id }] }, workspace, inventory)).toBeNull();
  });
  it('never offers a copy action for a bare port, wildcard, malformed host or unallocated port', () => {
    expect(clientAddress(direct, [group], [entry])).toBeNull();
    expect(clientAddress({ ...direct, pinned_ingress_node_id: entry.id }, [], [entry])).toBe('entry.example:8100');
    for (const host of ['0.0.0.0', '::', 'bad@host', 'https://example.com', 'bad.example:80']) {
      expect(clientAddress(direct, [{ ...group, public_addrs: [host] }], [])).toBeNull();
    }
    const ready = { ...group, public_addrs: ['2001:db8::5/128'] };
    expect(clientAddress(direct, [ready], [])).toBe('[2001:db8::5]:8100');
    expect(clientAddress({ ...direct, listen_port_start: 0 }, [ready], [])).toBeNull();
  });
});
