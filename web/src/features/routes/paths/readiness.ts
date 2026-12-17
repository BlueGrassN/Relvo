import { isIngress } from '../IngressChoice';
import {
  eligible, enrolled, hasIngressAddress, ingressNodes, inventoryIssue, legOptions,
  type NamedPath, type PathInventory,
} from './inventory';

// Hide the empty create form only when no choice in it can resolve the issue.
// Existing drafts remain editable even while inventory is incomplete.
export function setupIssue(inventory: PathInventory) {
  if (inventory.retry) return 'errors.inventory';
  if (inventory.pending) return 'loading';
  const { nodes, groups, members } = inventory;
  const available = nodes.filter(eligible);
  if (available.length < 2) return 'errors.enroll';
  const incoming = new Set(groups.filter(isIngress).map(g => g.id));
  const outgoing = new Set(groups.filter(g => g.role === 'egress' || g.role === 'hybrid').map(g => g.id));
  if (!incoming.size || !outgoing.size) return 'roles';

  const roleNodes = (groupIds: Set<string>) => {
    const ids = new Set(members.filter(m => groupIds.has(m.group_id)).map(m => m.node_id));
    return available.filter(n => ids.has(n.id));
  };
  const entries = roleNodes(incoming);
  const exits = roleNodes(outgoing);
  if (!entries.length || !exits.length) {
    const missing = !entries.length ? incoming : outgoing;
    const keys = new Set(nodes.filter(n => !enrolled(n)).map(n => n.id));
    if (members.some(m => missing.has(m.group_id) && keys.has(m.node_id))) return 'errors.enroll';
    return !entries.length ? 'errors.ingress' : 'errors.exit';
  }
  if (entries.length === 1 && exits.length === 1 && entries[0].id === exits[0].id) return 'roles';
  if (!entries.some(hasIngressAddress)) return 'errors.ingressAddress';
  return null;
}

export function draftIssue(path: NamedPath, inventory: PathInventory) {
  if (!path.group) return null;
  const issue = inventoryIssue(path, inventory);
  if (!issue) return null;
  if (issue !== 'errors.choose' && issue !== 'errors.loop') return issue;
  for (const [index, leg] of path.legs.entries()) {
    const options = legOptions(inventory, path, index);
    if (leg.nodeId ? options.some(n => n.id === leg.nodeId) : options.length) continue;
    // A hybrid group may contain all possible exits. Pinning another
    // ingress releases the remaining group members for this leg.
    const released = legOptions(inventory, { ...path, group: '', pin: '' }, index);
    const used = new Set(path.legs.map(l => l.nodeId));
    if (released.length && ingressNodes(inventory, path.group).some(n =>
      !used.has(n.id) && hasIngressAddress(n) && (released.length > 1 || released[0].id !== n.id))) {
      return 'pinFirst';
    }
    if (leg.transport === 'weighted_tls') return 'weightedHint';
    if (leg.nodeId) return issue;
    return index === path.legs.length - 1 ? 'needExit' : 'needRelay';
  }
  return null;
}
