import { describe, expect, it } from 'vitest';
import type { NodeGroupResponse, NodeResponse } from '../routesApi';
import { entryOptions, suggestName } from './entries';
import { inventoryIssue, nodeLeg, type NamedPath, type PathInventory } from './inventory';

const id = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const nodes = ['Entry', 'Relay', 'Exit'].map<NodeResponse>((name, i) => ({
  name, id: id(i), status: 'online', origin: 'local', billing_timezone: 'UTC',
  tunnel_endpoint: { mode: 'auto_tls', addr: '2001:db8::' + (i + 1), port: 22000 },
}));
const groups = nodes.map<NodeGroupResponse>((node, i) => ({
  id: id(i + 10), name: node.name, role: 'hybrid', billing_direction: 'both', multiplier_mode: 'ingress_only',
  multiplier_bps: 10000, overhead_factor_bps: 10000, allow_private_targets: false,
}));
const inventory: PathInventory = {
  nodes, groups, members: nodes.map((node, i) => ({ node_id: node.id, group_id: groups[i].id })),
};
const path: NamedPath = { name: '', group: groups[0].id, pin: nodes[0].id, legs: [nodeLeg(nodes[1]), nodeLeg(nodes[2])] };

describe('node based tunnels', () => {
  it('pairs one entry group with an explicit pin and never guesses across different billing groups', () => {
    expect(entryOptions(inventory).entry(nodes[0].id)).toEqual({ pin: path.pin, group: path.group });
    const extra = { node_id: path.pin, group_id: groups[1].id };
    const choices = entryOptions({ ...inventory, members: [...inventory.members, extra] });
    expect(choices.entry(nodes[0].id)).toEqual({ pin: path.pin, group: '' });
    expect(choices.choices(path.pin)).toHaveLength(2);
    expect(choices.dedicated(groups[0])).toBe(true);
    expect(choices.dedicated(groups[1])).toBe(false);
    const unknown = entryOptions({ ...inventory, nodes: [nodes[0]], members: [...inventory.members, extra] });
    expect(unknown.dedicated(groups[1])).toBe(false);
  });

  it('uses a short unique label without splitting a Unicode character', () => {
    const name = suggestName(path, inventory, []);
    expect(name).toBe('Entry → Relay → Exit');
    expect(suggestName(path, inventory, [{ ...path, name: name.toLowerCase() }])).toBe(name + ' (2)');
    const long = { ...inventory, nodes: nodes.map(n => ({ ...n, name: '🚆'.repeat(100) })) };
    const full = suggestName(path, long, []);
    expect(full.length).toBeLessThanOrEqual(64);
    expect(encodeURIComponent(full)).not.toContain('%EF%BF%BD');
    expect(suggestName({ ...path, legs: [nodeLeg()] }, inventory, [])).toBe('');
  });

  it('requires TLS at the managed listener and never silently changes a legacy transport or address', () => {
    expect(inventoryIssue(path, inventory)).toBeNull();
    const leg = nodeLeg(nodes[2], 'wss');
    expect(leg).toMatchObject({ transport: 'wss', endpoint: '', automatic: false });
    expect(inventoryIssue({ ...path, legs: [leg] }, inventory)).toBe('errors.address');
    expect(inventoryIssue({ ...path, legs: [{ ...leg, endpoint: '[2001:db8::3]:22000' }] }, inventory)).toBe('errors.tls');
    const custom = { ...leg, automatic: false, endpoint: 'legacy.example:8443' };
    expect(inventoryIssue({ ...path, legs: [custom] }, inventory)).toBeNull();
    expect(inventoryIssue(path, { ...inventory, pending: true })).toBe('loading');
    expect(inventoryIssue(path, { ...inventory, retry: () => {} })).toBe('errors.inventory');
    expect(inventoryIssue(path, { ...inventory, nodes: nodes.map(n =>
      n === nodes[2] ? { ...n, tunnel_endpoint: { mode: 'auto_tls', addr: 'new.example', port: 21000 } } : n) })).toBe('errors.changed');
  });

  it('does not infer missing ports or translate an invalid automatic listener into an old address', () => {
    const invalid: Record<string, string | number>[] = [{ addr: 'host:443' }, { addr: 'host', port: '443' }, { host: 'host', port: 443 },
      { addr: 'service', port: 0 }, { addr: 'service', port: 0.5 }, { addr: 'user@host', port: 443 }];
    for (const item of invalid) {
      const leg = nodeLeg({ ...nodes[2], tunnel_endpoint: { mode: 'auto_tls', ...item } });
      expect(leg).toMatchObject({ automatic: false, endpoint: '' });
    }
  });
});
