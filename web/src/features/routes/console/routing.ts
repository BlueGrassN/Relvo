import { reuseSelection, type PathSelection } from '../paths/selection';
import { validAddress, type PathInventory } from '../paths/inventory';
import { routeDisplayAddress } from '../billing';
import { ruleManagement } from '../routeAccess';
import type { NodeGroupResponse, NodeResponse, RouteResponse } from '../routesApi';

export interface ReuseDraft {
  reuseRoute: RouteResponse;
  startPath?: PathSelection;
}

export function reuseDraft(rule: RouteResponse, workspace: string | undefined, inventory: PathInventory): ReuseDraft | null {
  if (!inventory.userId || !workspace || rule.workspace_id !== workspace || rule.lifecycle_state !== 'active'
      || !Array.isArray(rule.hops) || ruleManagement(rule) || rule.direction !== 'forward' || rule.matcher_type !== 'port'
      || !['tcp', 'udp', 'tcp_udp'].includes(rule.protocol)) return null;
  const rates = [rule.rate_limit?.default_rate_bps, rule.bandwidth_up_bps, rule.bandwidth_down_bps];
  if (rates.some(rate => rate != null && (!Number.isSafeInteger(rate) || rate < 0))) return null;
  if (rule.hops.length) {
    // Never fall back to direct when a managed route becomes unavailable.
    const startPath = reuseSelection(rule, inventory);
    return startPath ? { reuseRoute: rule, startPath } : null;
  }
  const group = inventory.groups.find(g => g.id === rule.ingress_group_id);
  if (!group || (group.role !== 'ingress' && group.role !== 'hybrid')) return null;
  const pin = rule.pinned_ingress_node_id;
  if (pin && (!inventory.nodes.some(n => n.id === pin) ||
      !inventory.members.some(m => m.group_id === group.id && m.node_id === pin))) return null;
  return { reuseRoute: rule };
}

/** The port-only fallback in routeDisplayAddress is useful in the portal's
 * port export, but cannot be used as a client address in its own right. */
export function clientAddress(rule: RouteResponse, groups: readonly NodeGroupResponse[], nodes: NodeResponse[]) {
  const address = routeDisplayAddress(rule, groups, nodes);
  if (!address || !validAddress(address)) return null;
  const host = address.slice(0, address.lastIndexOf(':'));
  return host === '0.0.0.0' || host === '[::]' ? null : address;
}
