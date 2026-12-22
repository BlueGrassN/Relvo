import { emptyHop, hopLimit, routeFormFromResponse, udpTunnelIssue, type HopForm, type RouteFormState } from '../routeForm';
import type { RouteResponse } from '../routesApi';
import { catalogScope } from './catalog';
import { eligible, ingressNodes, inventoryIssue, legOptions, nativeTransport, nodeLeg, type Leg, type NamedPath, type PathInventory } from './inventory';

export interface PathSelection {
  scope: string;
  path: NamedPath;
  exit?: Leg;
}

// Compare the saved snapshot, excluding a deliberate rule-only exit override.
// A renamed or replaced path must remain independently selectable.
export function samePath(a: NamedPath, b: NamedPath) {
  return a.name === b.name && a.group === b.group && a.pin === b.pin && a.legs.length === b.legs.length
    && a.legs.every((leg, i) => {
      const other = b.legs[i];
      return leg.nodeId === other.nodeId && leg.transport === other.transport
        && leg.endpoint === other.endpoint && leg.automatic === other.automatic;
    });
}

export function effectivePath({ path, exit }: PathSelection): NamedPath {
  return exit ? { ...path, legs: [...path.legs.slice(0, -1), exit] } : path;
}

export function certificateName(id: string) {
  return id.replaceAll('-', '').toLowerCase() + '.node.relvo.internal';
}

function fromLeg(leg: Leg): HopForm {
  return { ...emptyHop(), node_id: leg.nodeId, endpoint: leg.endpoint, scheme: leg.transport,
    server_name: leg.transport === 'cdn_wss' ? '' : certificateName(leg.nodeId) };
}

export function pathPatch(selection: PathSelection): Partial<RouteFormState> {
  const { group, pin, legs } = effectivePath(selection);
  return {
    ingress_group_id: group, pinned_ingress_node_id: pin,
    link_mode: legs.length === 1 ? 'single' : 'multi', hops: legs.map(fromLeg),
  };
}

function sameHops(a: HopForm[], b: HopForm[]) {
  return a.length === b.length && a.every((hop, i) => {
    const other = b[i];
    return hop.node_id === other.node_id && hop.endpoint === other.endpoint && hop.origin === other.origin
      && hop.scheme === other.scheme
      && hop.pinned_spki_sha256 === other.pinned_spki_sha256 && hop.via_endpoint === other.via_endpoint
      && hop.server_name === other.server_name;
  });
}

// Omit unchanged hop arrays on PUT. The response deliberately omits secrets.
export function unchangedHops(form: RouteFormState, initial: RouteResponse) {
  return sameHops(form.hops, routeFormFromResponse(initial).hops);
}

export function protectedPath(form: RouteFormState, initial?: RouteResponse | null) {
  return form.hops.some(h => h.origin !== 'local' || h.pinned_spki_sha256 || h.via_endpoint)
    || Boolean(initial?.hops?.some(h => h.grant_id || 'proof' in h || 'tunnel_credential' in h || h.pinned_spki_sha256 || h.via_endpoint));
}

// Re-open a saved managed rule independently of browser storage. Custom
// routes whose parameters cannot round-trip stay in the advanced editor.
export function existingSelection(scope: string, form: RouteFormState, initial?: RouteResponse | null): PathSelection | null {
  if (!initial || !form.hops.length || form.hops.some(h => h.extension !== undefined) || protectedPath(form, initial) || !unchangedHops(form, initial)) return null;
  const legs: Leg[] = [];
  for (const hop of form.hops) {
    if (hop.server_name !== (hop.scheme === 'cdn_wss' ? '' : certificateName(hop.node_id))) return null;
    legs.push({ nodeId: hop.node_id, endpoint: hop.endpoint, transport: hop.scheme, automatic: !nativeTransport(hop.scheme) });
  }
  return { scope, path: { name: '', group: form.ingress_group_id, pin: form.pinned_ingress_node_id, legs } };
}

export function pathIssue(form: RouteFormState, selection: PathSelection | null, inventory: PathInventory, initial?: RouteResponse | null): string | null {
  if (form.hops.length > hopLimit(form, inventory.maxHops, initial)) return 'errors.count';
  const editor = inventory.pathEditor;
  if (form.hops.some(h => h.extension !== undefined)) {
    if (!editor?.hop || selection) return 'errors.mode';
    return editor.hop.issue(form, inventory, initial);
  }
  if (editor && form.hops.some(hop => hop.scheme === editor.scheme)) {
    const issue = editor.formIssue(form);
    if (issue) return issue;
    if (!selection) selection = existingSelection(catalogScope(inventory.userId, form.workspace_id) ?? '', form, initial);
  }
  if (!selection) {
    if (!form.hops.length) return null;
    if (form.direction === 'reverse') {
      const [exit] = form.hops;
      const group = form.ingress_group_id;
      const pin = form.pinned_ingress_node_id;
      if (form.hops.length !== 1 || exit.origin !== 'local' || exit.via_endpoint || exit.pinned_spki_sha256
        || (exit.scheme !== 'tls' && !inventory.transports?.some(t => t.scheme === exit.scheme && t.supportsReverse))
        || form.matcher_type !== 'port' || form.targets.length !== 1 || form.protocol === 'tcp_udp') return 'errors.mode';
      const udpIssue = udpTunnelIssue(form, initial, inventory.transports);
      if (udpIssue) return udpIssue;
      if (inventory.pending) return 'loading';
      if (inventory.retry) return 'errors.inventory';
      const entry = ingressNodes(inventory, group).find(n => n.id === pin);
      if (!entry) return 'errors.pin';
      const listener = nodeLeg(entry, exit.scheme);
      if (!listener.automatic || (exit.endpoint && exit.endpoint !== listener.endpoint)) return 'errors.ingressAddress';
      const exits = legOptions(inventory, { name: '', group, pin, legs: [nodeLeg()] }, 0);
      return exits.some(n => n.id === exit.node_id) ? null : 'errors.exit';
    }
    if (form.hops.every(hop => nativeTransport(hop.scheme))) {
      if (initial && unchangedHops(form, initial)) return null;
      if (inventory.pending) return 'loading';
      const localIds = new Set(inventory.nodes.filter(eligible).map(node => node.id));
      return form.hops.every(hop => hop.origin === 'local' && localIds.has(hop.node_id)) ? null : 'errors.choose';
    }
    const [hop] = form.hops;
    if (form.hops.length !== 1 || udpTunnelIssue(form, initial, inventory.transports) || form.matcher_type !== 'port'
      || form.direction !== 'forward' || form.targets.length !== 1 || hop.via_endpoint
      || hop.origin !== 'local' || hop.server_name !== certificateName(hop.node_id)) return 'errors.mode';
    return inventoryIssue({ name: '', group: form.ingress_group_id, pin: form.pinned_ingress_node_id,
      legs: [{ nodeId: hop.node_id, endpoint: hop.endpoint, transport: hop.scheme, automatic: true }] }, inventory);
  }
  if (selection.scope !== catalogScope(inventory.userId, form.workspace_id)) return 'errors.scope';
  if (protectedPath(form, initial)) return 'errors.protected';
  if (initial?.pinned_ingress_node_id && initial.pinned_ingress_node_id !== selection.path.pin) return 'errors.pinnedEdit';
  if (form.matcher_type !== 'port' || form.direction !== 'forward') return 'errors.mode';
  const udpIssue = udpTunnelIssue(form, initial, inventory.transports);
  if (udpIssue) return udpIssue;
  const { group, pin, legs } = effectivePath(selection);
  if (form.ingress_group_id !== group || form.pinned_ingress_node_id !== pin
      || !sameHops(form.hops, legs.map(fromLeg))) return 'errors.modified';
  if (legs.some(l => !nativeTransport(l.transport)) && form.targets.length !== 1) return 'errors.mode';
  // A speed or remark edit omits the unchanged hops from the PUT. A
  // transient inventory refresh must not force a rewrite of this path.
  if (legs.every(l => nativeTransport(l.transport)) && initial && initial.workspace_id === form.workspace_id && initial.ingress_group_id === group
      && (initial.pinned_ingress_node_id ?? '') === pin && unchangedHops(form, initial)) return null;
  return inventoryIssue(effectivePath(selection), inventory);
}

export function reuseSelection(rule: RouteResponse, inventory: PathInventory): PathSelection | null {
  const scope = catalogScope(inventory.userId, rule.workspace_id);
  if (!scope || !rule.hops?.length || rule.hops.some((h, i) => h.hop_index !== i || !h.scheme)) return null;
  const form = routeFormFromResponse(rule, inventory.pathEditor?.hop);
  const selection = existingSelection(scope, form, rule);
  return selection && !pathIssue(form, selection, inventory) ? selection : null;
}
