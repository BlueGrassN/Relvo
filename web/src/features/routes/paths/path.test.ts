import { describe, expect, it } from 'vitest';
import { buildCreatePayload, emptyRouteForm, routeFormFromResponse } from '../routeForm';
import type { NodeGroupResponse, NodeResponse, RouteResponse } from '../routesApi';
import { parsePaths, nameIssue, catalogScope } from './catalog';
import { draftIssue, setupIssue } from './readiness';
import { eligible, hasIngressAddress, inventoryIssue, legOptions, nodeLeg, validAddress, type NamedPath, type PathInventory } from './inventory';
import { effectivePath, pathIssue, pathPatch, protectedPath, reuseSelection, samePath, unchangedHops } from './selection';

const id = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const node = (n: number): NodeResponse => ({
  id: id(n), name: 'Node ' + n, status: 'online', origin: 'local', billing_timezone: 'UTC',
  tunnel_endpoint: { addr: 'node' + n + '.example', port: 8443,
    tunnel_listens: [{ scheme: 'wss', addr: 'node' + n + '.example', port: 9443 }] },
});
const group = (n: number, role: string): NodeGroupResponse => ({
  id: id(n), name: role + n, role, billing_direction: 'both', multiplier_mode: 'ingress_only',
  multiplier_bps: 10000, overhead_factor_bps: 10000, allow_private_targets: false,
});
const [entry, relay, exit, alternate, extra] = [1, 2, 3, 4, 5].map(node);
const inventory: PathInventory = {
  userId: id(42), nodes: [entry, relay, exit, alternate, extra],
  groups: [group(100, 'ingress'), group(101, 'relay'), group(102, 'egress')],
  members: [[100, 1], [101, 2], [102, 3], [102, 4], [101, 5]].map(([g, n]) => ({ group_id: id(g), node_id: id(n) })),
};
const workspace = id(31);
const scope = catalogScope(inventory.userId, workspace)!;
const path: NamedPath = {
  name: 'Tokyo', group: id(100), pin: entry.id, legs: [nodeLeg(relay), nodeLeg(exit, 'wss')],
};
const selection = { scope, path };
const draft = { ...emptyRouteForm(workspace), ...pathPatch(selection) };
const persisted: RouteResponse = {
  ...buildCreatePayload(draft), id: id(90), lifecycle_state: 'active', traffic_used_bytes: 0,
};

describe('managed tunnel inventory and route creation', () => {
  it('round-trips manual WebSocket paths and honours a configured template allowance', () => {
    const cdn = { ...nodeLeg(exit, 'cdn_wss'), endpoint: 'edge.example:443/link?x=1' };
    const route = { ...path, legs: [nodeLeg(relay), cdn] };
    expect(inventoryIssue(route, inventory)).toBeNull();
    expect(parsePaths([route])).toEqual([route]);
    expect(parsePaths.bind(null, [{ ...route, legs: [{ ...cdn, automatic: true }] }])).toThrow();
    const form = { ...emptyRouteForm(workspace), ...pathPatch({scope, path:route}) };
    expect(form.hops[1]).toMatchObject({scheme: 'cdn_wss', endpoint: cdn.endpoint, server_name: ''});
    expect(reuseSelection({ ...persisted, ...buildCreatePayload(form) }, inventory)?.path.legs[1]).toEqual(cdn);
    const longer = { ...route, legs: [nodeLeg(relay), nodeLeg(extra), nodeLeg(node(6)), cdn] };
    expect(() => parsePaths([longer])).toThrow();
    expect(parsePaths([longer], 4)).toEqual([longer]);
    expect(() => parsePaths([route], 1)).toThrow();
  });

  it('requires a hex encoding of the 32-byte public key when inventory includes enrollment data', () => {
    const key = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
    expect(eligible({ ...entry, ed25519_pubkey: key.toUpperCase() })).toBe(true);
    for (const value of ['', 'not enrolled', key.slice(1), key + 'f', 'g'.repeat(64), key + '\n']) {
      const unregistered = { ...exit, ed25519_pubkey: value };
      const changed = { ...inventory, nodes: [entry, relay, unregistered] };
      expect(eligible(unregistered)).toBe(false);
      expect(legOptions(changed, path, 1)).toEqual([]);
      expect(inventoryIssue(path, changed)).toBe('errors.enroll');
      expect(reuseSelection(persisted, changed)).toBeNull();
      expect(setupIssue(changed)).toBe('errors.enroll');
      expect(pathIssue(draft, selection, changed, persisted)).toBeNull();
    }
    expect(inventoryIssue(path, { ...inventory, nodes: [{ ...entry, ed25519_pubkey: '' }, relay, exit] })).toBe('errors.enroll');
  });

  it('guides first use to enrollment, role membership or the missing address', () => {
    expect(setupIssue(inventory)).toBeNull();
    expect(setupIssue({ ...inventory, nodes: [] })).toBe('errors.enroll');
    expect(setupIssue({ ...inventory, groups: [] })).toBe('roles');
    expect(setupIssue({ ...inventory, members: [] })).toBe('errors.ingress');
    expect(setupIssue({ ...inventory, members: inventory.members.slice(0, 2) })).toBe('errors.exit');
    const absent = { ...inventory, nodes: [{ ...entry, tunnel_endpoint: null }, relay, exit] };
    expect(setupIssue(absent)).toBe('errors.ingressAddress');
    expect(draftIssue(path, absent)).toBe('errors.ingressAddress');
    expect(draftIssue({ ...path, legs: [nodeLeg({ ...exit, tunnel_endpoint: null })] }, inventory)).toBe('errors.address');
  });

  it('offers a specific pin only when it will release a different node in a hybrid group', () => {
    const hybrid = { ...inventory, nodes: [entry, exit], groups: [group(100, 'hybrid')],
      members: [entry, exit].map(n => ({ group_id: path.group, node_id: n.id })) };
    const empty = { ...path, pin: '', legs: [nodeLeg()] };
    expect(setupIssue(hybrid)).toBeNull();
    expect(draftIssue(empty, hybrid)).toBe('pinFirst');
    expect(draftIssue({ ...empty, pin: entry.id }, hybrid)).toBeNull();
    expect(draftIssue({ ...empty, pin: entry.id, legs: [nodeLeg(), nodeLeg(exit)] }, hybrid)).toBe('needRelay');
    expect(draftIssue({ ...empty, legs: [nodeLeg(exit)] }, hybrid)).toBe('pinFirst');
    expect(draftIssue({ ...empty, pin: entry.id, legs: [nodeLeg(exit)] }, hybrid)).toBeNull();
  });

  it('detaches a changed saved path without confusing a rule-only override with a changed path', () => {
    const selected = { ...selection, exit: nodeLeg(alternate) };
    expect(samePath(selected.path, structuredClone(path))).toBe(true);
    expect(samePath(selected.path, effectivePath(selected))).toBe(false);
    for (const patch of [{ name: 'new' }, { pin: '' }, { group: id(101) }, { legs: [nodeLeg(exit)] },
      { legs: [nodeLeg(relay, 'wss'), path.legs[1]] },
      { legs: [{ ...path.legs[0], endpoint: 'other.example:8080' }, path.legs[1]] },
      { legs: [path.legs[0], { ...path.legs[1], automatic: false }] }]) {
      expect(samePath(path, { ...path, ...patch })).toBe(false);
    }
  });

  it('produces managed certificate names, transport and contiguous indices for the signed route API', () => {
    expect(pathIssue(draft, selection, inventory)).toBeNull();
    expect(persisted.hops).toMatchObject([
      { node_id: relay.id, hop_index: 0, scheme: 'tls', endpoint: 'node2.example:8443',
        server_name: '00000000000040008000000000000002.node.relvo.internal' },
      { node_id: exit.id, hop_index: 1, scheme: 'wss', endpoint: 'node3.example:9443',
        server_name: '00000000000040008000000000000003.node.relvo.internal' },
    ]);
    expect(persisted).toMatchObject({ ingress_group_id: id(100), pinned_ingress_node_id: entry.id, protocol: 'tcp' });
    expect(JSON.stringify(persisted)).not.toContain('tunnel_credential');
  });

  it('overrides only the final node in a new rule, an edited rule or a copy made in another browser', () => {
    const copy = reuseSelection(persisted, inventory)!;
    for (const original of [selection, copy]) {
      const next = { ...original, exit: nodeLeg(alternate, 'wss') };
      const form = { ...draft, ...pathPatch(next) };
      expect(pathIssue(form, next, inventory, persisted)).toBeNull();
      expect(unchangedHops(form, persisted)).toBe(false);
      expect(form.hops[0]).toEqual(draft.hops[0]);
      expect(form.hops[1]).toMatchObject({ node_id: alternate.id, endpoint: 'node4.example:9443',
        server_name: '00000000000040008000000000000004.node.relvo.internal' });
      expect(effectivePath(original).legs.at(-1)?.nodeId).toBe(exit.id);
      expect(persisted.hops[1].node_id).toBe(exit.id);
      expect(form.targets).toBe(draft.targets);
    }
  });

  it('accepts local TLS/WSS paths with 1–3 hops only, with roles and uniqueness checked at use time', () => {
    const check = (...nodes: NodeResponse[]) => inventoryIssue({ ...path, legs: nodes.map(n => nodeLeg(n)) }, inventory);
    expect(check(exit)).toBeNull();
    expect(check(relay, extra, exit)).toBeNull();
    expect(check()).toBe('errors.count');
    expect(check(relay, alternate, extra, exit)).toBe('errors.count');
    expect(check(relay)).toBe('errors.exit');
    expect(check(entry, exit)).toBe('errors.loop');
    expect(check(exit, exit)).toBeTruthy();
    expect(inventoryIssue(path, { ...inventory, nodes: [entry, relay] })).toBe('errors.exit');
    expect(inventoryIssue(path, { ...inventory, nodes: [entry, relay, { ...exit, status: 'drain' }] })).toBe('errors.exit');
    expect(inventoryIssue(path, { ...inventory, nodes: [entry, relay, { ...exit, origin: 'peer' }] })).toBe('errors.exit');
    expect(inventoryIssue(path, { ...inventory, members: [] })).toBe('errors.pin');
    const multi = { ...inventory, members: [...inventory.members, { group_id: path.group, node_id: relay.id }] };
    expect(inventoryIssue(path, multi)).toBeNull();
    expect(inventoryIssue({ ...path, pin: '' }, multi)).toBe('errors.loop');
  });

  it('derives valid addresses and demands a manual address when the listener is ambiguous or absent', () => {
    expect(nodeLeg({ ...exit, tunnel_endpoint: { addr: '2001:db8::1', port: 8443 } }).endpoint).toBe('[2001:db8::1]:8443');
    const invalid: NodeResponse['tunnel_endpoint'][] = ['a.example:123', ['a.example:123'], { host: 'a.example', port: 123 },
      { addr: 'a.example', port: '123' }, { addr: 'a.example', port: 25 }];
    for (const tunnel_endpoint of invalid) {
      expect(nodeLeg({ ...exit, tunnel_endpoint }).endpoint).toBe('');
      expect(hasIngressAddress({ ...entry, public_addrs: ['entry.example:8080'], tunnel_endpoint })).toBe(false);
    }
    expect(nodeLeg({ ...exit, tunnel_endpoint: ['a.example:123', 'b.example:123'] }).endpoint).toBe('');
    expect(nodeLeg({ ...exit, tunnel_endpoint: null }).automatic).toBe(false);
    for (const value of ['a:0', 'a:65536', 'https://bad:123', 'name@host:443', '2001:db8::1:443', 'a:3/']) {
      expect(validAddress(value)).toBe(false);
    }
    const newNodes = [entry, relay, { ...exit, tunnel_endpoint: { addr: 'moved.example', port: 8443 } }];
    expect(pathIssue(draft, selection, { ...inventory, nodes: newNodes })).toBe('errors.changed');
    const fixed = { ...selection, exit: { ...nodeLeg(exit), endpoint: 'custom.example:123', automatic: false } };
    expect(pathIssue({ ...draft, ...pathPatch(fixed) }, fixed, { ...inventory, nodes: newNodes })).toBeNull();
  });

  it('requires an enrolled local node for a new manual path', () => {
    expect(pathIssue(draft, null, inventory)).toBeNull();
    for (const nodes of [[entry, relay], [entry, relay, { ...exit, ed25519_pubkey: '' }]]) {
      expect(pathIssue(draft, null, { ...inventory, nodes })).toBe('errors.choose');
    }
  });

  it('reuses a signed UDP rule over local TLS and WSS and rechecks every protocol restriction', () => {
    const udp = { ...draft, protocol: 'udp' as const };
    expect(pathIssue(udp, selection, inventory)).toBeNull();
    expect(pathIssue({ ...udp, cutoff_mode_override: 'hard_cut' }, selection, inventory)).toBeNull();
    const saved = { ...persisted, protocol: 'udp' as const };
    const copy = reuseSelection(saved, inventory)!;
    expect(copy.path.legs.map(leg => leg.transport)).toEqual(['tls', 'wss']);
    expect(pathIssue(udp, selection, { ...inventory, nodes: [] }, saved)).toBeNull();
    expect(pathIssue({ ...udp, targets: [...draft.targets, ...draft.targets] }, selection, inventory)).toBe('errors.udpOptions');
    expect(pathIssue({ ...udp, inbound_proxy_protocol: 'auto', trusted_proxies_text: '192.0.2.1',
      outbound_proxy_protocol: 'v2' }, selection, inventory)).toBeNull();
  });

  it('rejects incompatible protocols, workspace changes, server pin clearing and silent path changes', () => {
    expect(pathIssue({ ...draft, protocol: 'tcp_udp' }, selection, inventory)).toBe('errors.mode');
    expect(pathIssue({ ...draft, matcher_type: 'tls_sni' }, selection, inventory)).toBe('errors.mode');
    expect(pathIssue({ ...draft, direction: 'reverse' }, selection, inventory)).toBe('errors.mode');
    expect(pathIssue({ ...draft, workspace_id: id(48) }, selection, inventory)).toBe('errors.scope');
    expect(pathIssue({ ...draft, hops: [] }, selection, inventory)).toBe('errors.modified');
    expect(pathIssue(draft, { ...selection, path: { ...path, pin: '' } }, inventory, persisted)).toBe('errors.pinnedEdit');
    expect(reuseSelection({ ...persisted, protocol: 'tcp_udp' }, inventory)).toBeNull();
    const loading = { ...inventory, members: [] };
    expect(reuseSelection(persisted, loading)).toBeNull();
    expect(pathIssue(draft, selection, loading, persisted)).toBeNull();
    expect(pathIssue(draft, selection, loading)).toBe('errors.pin');
  });

  it('does not copy exceptional hops or overwrite hidden credentials during unrelated edits', () => {
    for (const field of ['grant_id', 'proof', 'pinned_spki_sha256', 'tunnel_credential', 'via_endpoint']) {
      const route = { ...persisted, hops: [{ ...persisted.hops[0], [field]: id(125) }, persisted.hops[1]] };
      const edit = routeFormFromResponse(route);
      expect(protectedPath(edit, route)).toBe(true);
      expect(unchangedHops(edit, route)).toBe(true);
      expect(reuseSelection(route, inventory)).toBeNull();
    }
  });
});

describe('workspace tunnel catalog', () => {
  it('scopes by authenticated user and workspace and checks name uniqueness', () => {
    expect(catalogScope(id(90), workspace)).not.toBe(scope);
    expect(catalogScope(inventory.userId, id(99))).not.toBe(scope);
    expect(catalogScope(undefined, workspace)).toBeNull();
    expect(nameIssue('  TOKYO ', [path])).toBe('errors.duplicate');
    expect(nameIssue(' ', [])).toBe('errors.name');
  });

  it('rejects duplicates, malformed paths, oversized lists and unknown fields', () => {
    expect(parsePaths([])).toEqual([]);
    for (const input of [null, undefined, {}, [path, { ...path, name: 'TOKYO' }],
      Array.from({ length: 101 }, (_, i) => ({ ...path, name: String(i) })),
      [{ ...path, legs: [{ ...path.legs[0], proof: 'test' }] }]]) {
      expect(() => parsePaths(input)).toThrow();
    }
  });
});
