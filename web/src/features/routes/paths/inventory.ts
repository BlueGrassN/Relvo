import type { RoutePathEditor, RouteTransport } from '../../../app/plugins';
import { listenerAddress, registeredAddress } from '../../nodes/transport';
import { formatHostPort } from '../../../lib/hostPort';
import type { JsonValue } from '../../nodes/dto';
import type { GroupMemberLike } from '../billing';
import { isValidHost, hopAuthority, isValidEndpoint, isUuid, NIL_UUID, MAX_HOPS, nativeTransport } from '../routeForm';
import type { NodeGroupResponse, NodeResponse } from '../routesApi';

export interface PathInventory {
  pathEditor?: RoutePathEditor;
  maxHops?: number;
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
  if (transport === 'cdn_wss') return { nodeId: node?.id ?? '', transport, endpoint: '', automatic: false };
  const endpoint = transport === 'tls' ? address(node?.tunnel_endpoint)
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

export function legOptions(inventory: PathInventory, path: NamedPath, index: number) {
  const exit = index === path.legs.length - 1;
  const groups = new Set(inventory.groups.filter(g =>
    g.role === 'egress' || g.role === 'hybrid' || (!exit && g.role === 'relay')).map(g => g.id));
  const candidates = new Set(inventory.members.filter(m => groups.has(m.group_id)).map(m => m.node_id));
  const unavailable = new Set(path.legs.filter((_, i) => i !== index).map(l => l.nodeId));
  if (path.pin) unavailable.add(path.pin);
  else for (const m of inventory.members) {
    if (m.group_id === path.group) unavailable.add(m.node_id);
  }
  return inventory.nodes.filter(n => eligible(n) && candidates.has(n.id) && !unavailable.has(n.id));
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
  const limit = legs.every(leg => nativeTransport(leg.transport)) ? inventory.maxHops ?? MAX_HOPS : MAX_HOPS;
  if (!legs.length || legs.length > limit) return 'errors.count';
  const editor = inventory.pathEditor;
  const custom = editor && legs.some(leg => leg.transport === editor.scheme);
  if (legs.some(l => !l.nodeId)) return 'errors.choose';
  const used = new Set(ingress.map(n => n.id));
  for (const leg of legs) {
    if (used.has(leg.nodeId)) return 'errors.loop';
    used.add(leg.nodeId);
    if (inventory.nodes.some(n => n.id === leg.nodeId && !enrolled(n))) return 'errors.enroll';
  }
  if (custom) return editor.inventoryIssue(path, inventory);
  for (const [index, leg] of legs.entries()) {
    const node = legOptions(inventory, path, index).find(n => n.id === leg.nodeId);
    if (!node) return index === legs.length - 1 ? 'errors.exit' : 'errors.relay';
    if (!nativeTransport(leg.transport)) {
      if (!leg.automatic || !transportOptions(node, inventory, legs.length).some(t => t.scheme === leg.transport)) return 'errors.listener';
      if (nodeLeg(node, leg.transport).endpoint !== leg.endpoint) return 'errors.changed';
      continue;
    }
    const authority = hopAuthority(leg.endpoint, leg.transport);
    if (!validAddress(authority) || (leg.transport === 'cdn_wss' && leg.automatic)) return 'errors.address';
    if (managedListener(node) && authority === address(node.tunnel_endpoint) && leg.transport !== 'tls') return 'errors.tls';
    if (leg.automatic && leg.endpoint !== nodeLeg(node, leg.transport).endpoint) return 'errors.changed';
  }
  return null;
}
