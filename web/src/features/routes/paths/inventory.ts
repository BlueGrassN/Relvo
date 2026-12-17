import type { RouteTransport } from '../../../app/plugins';
import { listenerAddress, registeredAddress } from '../../nodes/transport';
import { formatHostPort } from '../../../lib/hostPort';
import type { JsonValue } from '../../nodes/dto';
import type { GroupMemberLike } from '../billing';
import { isValidHost, isValidEndpoint, isUuid, NIL_UUID, MAX_HOPS, nativeTransport } from '../routeForm';
import type { NodeGroupResponse, NodeResponse } from '../routesApi';

export interface PathInventory {
  weightedExits?: boolean;
  transports?: readonly RouteTransport[];
  userId?: string;
  pending?: boolean;
  retry?: () => void;
  nodes: readonly NodeResponse[];
  groups: readonly NodeGroupResponse[];
  members: readonly GroupMemberLike[];
}

export interface Leg {
  nodeId: string;
  transport: string;
  endpoint: string;
  automatic: boolean;
}

export interface NamedPath {
  name: string;
  group: string;
  pin: string;
  legs: Leg[];
}

export function validId(id: string) {
  return isUuid(id) && id !== NIL_UUID && id.trim() === id;
}

export function validAddress(value: string) {
  if (value.length > 260 || !isValidEndpoint(value) || value !== value.trim()) return false;
  const host = value.slice(0, value.lastIndexOf(':'));
  return (!host.includes(':') || host.startsWith('[')) && isValidHost(host);
}

function address(value: JsonValue | undefined): string {
  const endpoint = listenerAddress(value);
  return endpoint ? formatHostPort(endpoint.addr, endpoint.port) : '';
}

export function managedListener(node?: NodeResponse) {
  const value = node?.tunnel_endpoint;
  return !!value && typeof value === 'object' && !Array.isArray(value) && value.mode === 'auto_tls';
}

export { nativeTransport };

export function transportOptions(node: NodeResponse | undefined, inventory: PathInventory, hops: number) {
  if (!node || hops !== 1 || !eligible(node)) return [];
  return (inventory.transports ?? []).filter(({ scheme }) =>
    validAddress(registeredAddress(node.tunnel_endpoint, scheme)));
}

export function nodeLeg(node?: NodeResponse, transport: Leg['transport'] = 'tls'): Leg {
  const endpoint = nativeTransport(transport) || transport === 'weighted_tls' ? address(node?.tunnel_endpoint)
    : registeredAddress(node?.tunnel_endpoint, transport);
  return { nodeId: node?.id ?? '', transport, endpoint, automatic: Boolean(endpoint) };
}

// Enrollment publishes a hex-encoded, 32-byte Ed25519 public key. Slim
// inventory projections can omit the field. An explicit empty value means
// enrollment has not completed. Cryptographic validation stays on the server.
export function enrolled(node: NodeResponse) {
  const key = node.ed25519_pubkey;
  return key === undefined || (typeof key === 'string' && /^[a-f0-9]{64}$/i.test(key));
}

export function eligible(node: NodeResponse) {
  return validId(node.id) && enrolled(node) && node.origin === 'local' && !node.peer_grant_id
    && (node.status === 'online' || node.status === 'offline');
}

export function ingressNodes(inventory: PathInventory, group: string) {
  const ids = new Set(inventory.members.filter(m => m.group_id === group).map(m => m.node_id));
  return inventory.nodes.filter(node => ids.has(node.id) && eligible(node));
}

export function exitMembers(inventory: PathInventory) {
  const exits = new Set(inventory.groups.filter(g => ['egress', 'hybrid'].includes(g.role)).map(g => g.id));
  const members = new Map<string, GroupMemberLike | null>();
  for (const member of inventory.members) {
    if (!exits.has(member.group_id)) continue;
    const usable = !members.has(member.node_id) && !member.is_backup && (member.weight ?? 0) > 0;
    members.set(member.node_id, usable ? member : null);
  }
  return members;
}

export function legOptions(inventory: PathInventory, path: NamedPath, index: number) {
  const pair = path.legs[index]?.transport === 'weighted_tls' ? exitMembers(inventory) : undefined;
  const other = path.legs[1 - index];
  const sharedGroup = pair?.get(other?.nodeId)?.group_id;
  const exit = !!pair || index === path.legs.length - 1;
  const groups = new Set(inventory.groups.filter(g =>
    g.role === 'egress' || g.role === 'hybrid' || (!exit && g.role === 'relay')).map(g => g.id));
  const candidates = new Set(inventory.members.filter(m => groups.has(m.group_id)).map(m => m.node_id));
  const unavailable = new Set(path.legs.filter((_, i) => i !== index).map(l => l.nodeId));
  if (path.pin) unavailable.add(path.pin);
  else for (const m of inventory.members) {
    if (m.group_id === path.group) unavailable.add(m.node_id);
  }
  return inventory.nodes.filter(n => eligible(n) && candidates.has(n.id) && !unavailable.has(n.id)
    && (!pair || (pair.get(n.id) && (!sharedGroup || pair.get(n.id)?.group_id === sharedGroup)
      && hasIngressAddress(n) && nodeLeg(n).endpoint !== other?.endpoint)));
}

export function hasIngressAddress(node: NodeResponse) {
  return Boolean(listenerAddress(node.tunnel_endpoint));
}

export function inventoryIssue(path: NamedPath, inventory: PathInventory): string | null {
  if (inventory.retry) return 'errors.inventory';
  if (inventory.pending) return 'loading';
  const { group, pin, legs } = path;
  if (!validId(group) || !inventory.groups.some(g => g.id === group && ['ingress', 'hybrid'].includes(g.role))) return 'errors.group';
  if (pin && inventory.nodes.some(n => n.id === pin && !enrolled(n))) return 'errors.enroll';
  const ingress = ingressNodes(inventory, group).filter(n => !pin || n.id === pin);
  if (!ingress.length) return pin ? 'errors.pin' : 'errors.ingress';
  if (ingress.length > 256) return 'errors.needPin';
  if (!ingress.some(hasIngressAddress)) return 'errors.ingressAddress';
  if (!legs.length || legs.length > MAX_HOPS) return 'errors.count';
  const weighted = legs.some(l => l.transport === 'weighted_tls');
  if (weighted && (!inventory.weightedExits || legs.length !== 2 || legs.some(l => l.transport !== 'weighted_tls'))) return 'errors.mode';
  if (legs.some(l => !l.nodeId)) return 'errors.choose';
  const used = new Set(ingress.map(n => n.id));
  for (const [index, leg] of legs.entries()) {
    if (used.has(leg.nodeId)) return 'errors.loop';
    used.add(leg.nodeId);
    if (inventory.nodes.some(n => n.id === leg.nodeId && !enrolled(n))) return 'errors.enroll';
    const node = legOptions(inventory, path, index).find(n => n.id === leg.nodeId);
    if (weighted) {
      if (!node || !leg.automatic) return 'weightedHint';
      if (nodeLeg(node).endpoint !== leg.endpoint) return 'errors.changed';
      continue;
    }
    if (!node) return index === legs.length - 1 ? 'errors.exit' : 'errors.relay';
    if (!nativeTransport(leg.transport)) {
      if (!leg.automatic || !transportOptions(node, inventory, legs.length).some(t => t.scheme === leg.transport)) return 'errors.listener';
      if (nodeLeg(node, leg.transport).endpoint !== leg.endpoint) return 'errors.changed';
      continue;
    }
    if (!validAddress(leg.endpoint)) return 'errors.address';
    const current = address(node.tunnel_endpoint);
    if (leg.automatic && leg.endpoint !== current) return 'errors.changed';
    if (managedListener(node) && leg.endpoint === current && leg.transport !== 'tls') return 'errors.tls';
  }
  return null;
}
