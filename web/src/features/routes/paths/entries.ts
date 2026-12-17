import type { NodeGroupResponse } from '../routesApi';
import { eligible, validId, type NamedPath, type PathInventory } from './inventory';

export function isIngress(group: NodeGroupResponse) {
  return group.role === 'ingress' || group.role === 'hybrid';
}

// An ingress may belong to multiple billing groups. Only an unambiguous
// membership can choose both the group and the pin on the operator's behalf.
export function entryOptions(inventory: PathInventory) {
  const groups = inventory.groups.filter(group => isIngress(group) && validId(group.id));
  const byGroup = new Map(groups.map(group => [group.id, group]));
  const memberships = new Map<string, NodeGroupResponse[]>();
  const size = new Map<string, number>();
  for (const { group_id, node_id } of inventory.members) {
    const group = byGroup.get(group_id);
    if (!group) continue;
    size.set(group_id, (size.get(group_id) ?? 0) + 1);
    const options = memberships.get(node_id) ?? [];
    options.push(group);
    memberships.set(node_id, options);
  }
  const nodes = inventory.nodes.filter(node => eligible(node) && memberships.has(node.id));
  const choices = (node: string) => memberships.get(node) ?? [];
  const entry = (pin: string) => {
    const options = choices(pin);
    return { pin, group: options.length === 1 ? options[0].id : '' };
  };
  return { nodes, groups, choices, entry, dedicated: (g: NodeGroupResponse) => g.role === 'hybrid' && size.get(g.id) === 1 };
}

function shorten(label: string, max: number) {
  if (label.length <= max) return label;
  return label.slice(0, max - 1).replace(/[\uD800-\uDBFF]$/, '') + '…';
}

// Generated labels are never persisted until Save. An edited or existing
// name remains untouched when the operator adjusts a hop.
export function suggestName(path: NamedPath, inventory: PathInventory, others: readonly NamedPath[]) {
  const nodeName = (id: string) => inventory.nodes.find(n => n.id === id)?.name;
  const start = path.pin ? nodeName(path.pin) : inventory.groups.find(g => g.id === path.group)?.name;
  const names = [start, ...path.legs.map(leg => nodeName(leg.nodeId))];
  if (names.some(name => !name?.trim())) return '';
  const limit = Math.floor((64 - (names.length - 1) * 3) / names.length);
  const base = names.map(name => shorten((name ?? '').replace(/[\p{Cc}\p{Cf}]/gu, '').trim(), limit)).join(' → ');
  const taken = new Set(others.map(p => p.name.toLowerCase()));
  let result = base;
  for (let i = 2; taken.has(result.toLowerCase()); i++) {
    const suffix = ' (' + i + ')';
    result = shorten(base, 64 - suffix.length) + suffix;
  }
  return result;
}
