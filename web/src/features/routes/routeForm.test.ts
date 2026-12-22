import { describe, expect, it } from 'vitest';
import {
  billedBytes,
  billingFactors,
  buildCreatePayload,
  buildUpdatePayload,
  combineMultiplierBps,
  deriveMatcherValue,
  effectiveMultiplierBps,
  emptyHop,
  emptyRouteForm,
  NIL_UUID,
  firstPublicAddr,
  formatHostPort,
  isValidCidrOrIp,
  isValidEndpoint,
  isValidHostname,
  multiplierBpsFromText,
  parseCidrList,
  routeDisplayAddress,
  routeFormFromResponse,
  routePortTableAddress,
  validateRouteForm,
  type RouteFormState,
} from './routeForm';
import type { NodeGroupResponse, RouteResponse } from './routesApi';
const WS = '11111111-1111-4111-8111-111111111111';
const NODE = '22222222-2222-4222-8222-222222222222';

function validForm(): RouteFormState {
  const f = emptyRouteForm(WS);
  f.matcher_value = '8443';
  f.targets = [{ host: '127.0.0.1', port: '8080', weight: '1', dns_policy: 'prefer_v4', allow_private_lan: false }];
  return f;
}

describe('validators', () => {
  it('uses a single custom port consistently in validation, matching and requests', () => {
    const f = validForm();
    f.port_mode = 'custom';
    f.listen_port_start = '8443';
    f.listen_port_end = '';
    expect(validateRouteForm(f, 'admin')).toEqual({});
    expect(deriveMatcherValue(f)).toBe('8443');
    expect(buildCreatePayload(f)).toMatchObject({ listen_port_start: 8443, listen_port_end: 8443 });
    f.matcher_type = 'tls_sni';
    f.matcher_value = 'app.example.com';
    expect(validateRouteForm(f, 'admin')).toEqual({});
    expect(deriveMatcherValue(f)).toBe('app.example.com');
    f.listen_port_end = '65536';
    expect(validateRouteForm(f, 'admin').listen_port_end).toBe('portRange');
  });
  it('accepts a minimal valid direct form', () => {
    expect(validateRouteForm(validForm(), 'admin')).toEqual({});
  });
  it('rejects bad workspace, port range overflow, span > 256', () => {
    const f = validForm();
    f.port_mode = 'custom';
    f.listen_port_start = '8000';
    f.listen_port_end = '9000';
    const errors = validateRouteForm(f, 'admin');
    expect(errors.workspace_id).toBeUndefined();
    expect(errors.listen_port_end).toBe('portSpan');
    f.listen_port_end = '7999';
    expect(validateRouteForm(f, 'admin').listen_port_end).toBe('portOrder');
    f.workspace_id = 'nope';
    expect(validateRouteForm(f, 'admin').workspace_id).toBe('uuid');
  });
  it.each(['bad_host!', 'Example.COM.', '*.example.com', '192.0.2.1', '::1'])('rejects invalid SNI %s', name => {
    const f = validForm();
    f.matcher_type = 'tls_sni';
    f.matcher_value = name;
    f.guard_sni_blacklist_text = name;
    expect(validateRouteForm(f, 'admin')).toMatchObject({ matcher_value: 'sniName', guard_sni_blacklist_text: 'sniName' });
    expect(isValidHostname('-bad.com')).toBe(false);
  });
  it('confines exact SNI routing to direct forward TCP and checks both lists', () => {
    const f = validForm();
    f.matcher_type = 'tls_sni';
    f.matcher_value = 'Site.EXAMPLE';
    const incompatible: Partial<RouteFormState>[] = [{ direction: 'reverse' }, { targets: [...f.targets, ...f.targets] },
      { hops: [emptyHop()] }, { protocol: 'udp' }];
    for (const change of incompatible) {
      expect(validateRouteForm({ ...f, ...change }, 'admin').matcher_type).toBe('sniMode');
    }
    f.guard_sni_whitelist_text = 'other.example';
    expect(validateRouteForm(f, 'admin').matcher_value).toBe('sniNotAllowed');
    f.guard_sni_whitelist_text += '\nsite.example';
    expect(validateRouteForm(f, 'admin')).toEqual({});
    expect(buildCreatePayload(f).matcher_value).toBe('site.example');
    f.guard_sni_blacklist_text = 'SITE.example';
    expect(validateRouteForm(f, 'admin').matcher_value).toBe('sniBlocked');
  });
  it('limits SNI lists to one TCP target and rejects fully blocked allow lists', () => {
    const f = validForm();
    f.guard_sni_whitelist_text = 'other.example\nsite.example';
    expect(validateRouteForm({ ...f, protocol: 'udp' }, 'admin')).toMatchObject({
      guard_sni_whitelist_text: 'sniGuardMode',
    });
    expect(validateRouteForm({ ...f, targets: [...f.targets, ...f.targets] }, 'admin')).toMatchObject({
      guard_sni_whitelist_text: 'sniGuardMode',
    });
    f.guard_sni_blacklist_text = 'SITE.example\nOTHER.example';
    expect(validateRouteForm(f, 'admin').guard_sni_blacklist_text).toBe('sniDenied');
    f.guard_sni_blacklist_text = 'SITE.example';
    expect(validateRouteForm(f, 'admin')).toEqual({});
  });
  it('validates CIDR lines and dedupes', () => {
    expect(isValidCidrOrIp('10.0.0.0/8')).toBe(true);
    expect(isValidCidrOrIp('10.0.0.1')).toBe(true);
    expect(isValidCidrOrIp('10.0.0.0/33')).toBe(false);
    expect(isValidCidrOrIp('2001:db8::/32')).toBe(true);
    const parsed = parseCidrList('10.0.0.0/8\n10.0.0.0/8\nbogus\n192.168.0.1');
    expect(parsed.values).toEqual(['10.0.0.0/8', '192.168.0.1']);
    expect(parsed.invalidIndexes).toEqual([2]);
  });
  it('defaults both PROXY directions to off and validates each version independently', () => {
    const f = validForm();
    expect(buildCreatePayload(f)).toMatchObject({ inbound_proxy_protocol: 'off', outbound_proxy_protocol: 'off', trusted_proxies: [] });
    f.inbound_proxy_protocol = 'auto';
    expect(validateRouteForm(f, 'admin').trusted_proxies_text).toBe('proxySource');
    f.trusted_proxies_text = '192.0.2.1';
    for (const protocol of ['tcp', 'udp', 'tcp_udp'] as const) {
      for (const inbound_proxy_protocol of ['off', 'v1', 'v2', 'auto'] as const) {
        for (const outbound_proxy_protocol of ['off', 'v1', 'v2'] as const) {
          const draft = { ...f, protocol, inbound_proxy_protocol, outbound_proxy_protocol };
          const expected: Record<string, string> = {};
          if (protocol !== 'tcp' && inbound_proxy_protocol === 'v1') expected.inbound_proxy_protocol = 'udpProxyV2';
          if (protocol !== 'tcp' && outbound_proxy_protocol === 'v1') expected.outbound_proxy_protocol = 'udpOutboundV2';
          expect(validateRouteForm(draft, 'admin')).toEqual(expected);
        }
      }
    }
  });
  it('rejects unknown PROXY values, including automatic output', () => {
    const draft = { ...validForm(), inbound_proxy_protocol: 'other', outbound_proxy_protocol: 'auto',
      trusted_proxies_text: '192.0.2.1' } as unknown as RouteFormState;
    expect(validateRouteForm(draft, 'admin')).toEqual({
      inbound_proxy_protocol: 'checkValue', outbound_proxy_protocol: 'checkValue',
    });
  });
  it('checks every mapped destination port', () => {
    const f = validForm();
    f.port_mode = 'custom';
    f.listen_port_start = '8443';
    f.listen_port_end = '8444';
    f.targets[0]!.port = '65535';
    expect(validateRouteForm(f, 'admin')['targets.0.port']).toBe('targetOverflow');
    f.targets[0]!.port = '24';
    expect(validateRouteForm(f, 'admin')['targets.0.port']).toBe('blockedPort');
  });

  it('requires a node and an independent endpoint even when dialing via a relay', () => {
    const f = validForm();
    const hop = { ...emptyHop(), via_endpoint: 'relay.example:443' };
    f.hops = [hop];
    expect(validateRouteForm(f, 'admin')).toMatchObject({ 'hops.0.node_id': 'required', 'hops.0.endpoint': 'required' });
    expect(buildCreatePayload(f).hops[0]).toMatchObject({ node_id: '', endpoint: '' });
    hop.node_id = NIL_UUID;
    expect(validateRouteForm(f, 'admin')['hops.0.node_id']).toBe('required');
    hop.node_id = NODE;
    hop.endpoint = 'exit.example:443';
    expect(validateRouteForm(f, 'admin')).toEqual({});
    expect(buildCreatePayload(f).hops[0]).toMatchObject({ node_id: NODE, scheme: 'tls',
      endpoint: 'exit.example:443', via_endpoint: 'relay.example:443' });
  });

  it.each(['cdn_wss', 'wss'])('checks the path and authority of %s endpoints', scheme => {
    const form = validForm();
    const hop = { ...emptyHop(), scheme, node_id: NODE, endpoint: 'edge.example:443/secure/path?ok=1',
      via_endpoint: 'relay.example:8443', server_name: 'alt.example', pinned_spki_sha256: 'b'.repeat(64) };
    form.hops = [hop];
    expect(validateRouteForm(form, 'admin')).toEqual({});
    expect(buildCreatePayload(form).hops[0]).toMatchObject(hop);
    for (const value of ['edge:443?q', 'edge:443/#', 'a@edge:443/path', 'edge:0/ok', 'host:443/a|b',
      'host:443/unsafe path', 'host:443/' + 'x'.repeat(504), 'wss://host:443/path']) {
      hop.endpoint = value;
      expect(validateRouteForm(form, 'admin')['hops.0.endpoint'], value).toBe('endpoint');
    }
  });

  it.each(['raw', 'TLS', 'unknown'])('rejects unregistered hop scheme %s', scheme => {
    const f = validForm();
    f.hops = [{ ...emptyHop(), scheme, node_id: NODE, endpoint: 'exit.example:443' }];
    expect(validateRouteForm(f, 'admin')['hops.0.scheme']).toBe('hopScheme');
  });

  it('preserves the complete path when rejecting or editing a rule beyond the default limit', () => {
    const form = validForm();
    form.hops = Array.from({ length: 4 }, (_, i) => ({ ...emptyHop(), node_id: NODE.slice(0, -1) + i, endpoint: 'node' + i + ':443' }));
    expect(validateRouteForm(form, 'admin').hops).toBe('maxHops');
    const before = buildCreatePayload(form);
    expect(before.hops.map(h => h.hop_index)).toEqual([0, 1, 2, 3]);
    expect(buildUpdatePayload({ ...form, remark: 'only' }, form)).toEqual({ remark: 'only' });
    const next = { ...form, hops: form.hops.map((hop, i) => i === 3 ? { ...hop, endpoint: 'other:443' } : hop) };
    const update = buildUpdatePayload(next, form);
    expect(update.hops).toHaveLength(4);
    expect(update.hops?.at(-1)?.endpoint).toBe('other:443');
  });
  it('rejects >3 hops, duplicate nodes, bad target port', () => {
    const f = validForm();
    f.hops = Array.from({ length: 4 }, () => ({
      node_id: NODE, scheme: 'tls' as const, endpoint: 'h:8443', via_endpoint: '', server_name: '',
      pinned_spki_sha256: '', origin: 'local' as const,
    }));
    const errors = validateRouteForm(f, 'admin');
    expect(errors.hops).toBe('maxHops');
    f.hops = f.hops.slice(0, 2);
    expect(validateRouteForm(f, 'admin').hops).toBe('duplicateNode');
    f.targets[0]!.port = '70000';
    expect(validateRouteForm(f, 'admin')['targets.0.port']).toBe('port');
  });
});

describe('payload builders (deny_unknown_fields whitelist)', () => {
  it('preserves inheritance and explicit target policies across edits', () => {
    const draft = { ...validForm(), dns_policy: 'v6_only' as const };
    draft.targets[0]!.dns_policy = '';
    const request = buildCreatePayload(draft);
    expect(request.targets[0]?.dns_policy).toBeNull();
    const opened = routeFormFromResponse({ ...request, id: WS } as RouteResponse);
    expect(opened.targets[0]?.dns_policy).toBe('');
    const edited = { ...opened, targets: [{ ...opened.targets[0]!, dns_policy: 'prefer_v4' as const }] };
    expect(buildUpdatePayload(edited, opened).targets?.[0]?.dns_policy).toBe('prefer_v4');
    expect(buildUpdatePayload(opened, edited).targets?.[0]?.dns_policy).toBeNull();
  });

  it('builds create payload with only landed keys, auto ports 0/0', () => {
    const f = validForm();
    f.multiplier_override_text = '0';
    f.hops = [{
      node_id: NODE, scheme: 'tls', endpoint: '203.0.113.10:8443', via_endpoint: '', server_name: 's.example.com',
      pinned_spki_sha256: 'a'.repeat(64), origin: 'local',
    }];
    const body = buildCreatePayload(f);
    expect(body.workspace_id).toBe(WS);
    expect(body.listen_port_start).toBe(0);
    expect(body.listen_port_end).toBe(0);
    expect(body.multiplier_override_bps).toBe(0);
    expect(body.confirm_free_rate).toBeUndefined();
    expect(billingFactors(f).effectiveBps).toBe(0);
    expect(validateRouteForm(f, 'admin').multiplier_override_text).toBeUndefined();
    expect(multiplierBpsFromText('0.00001')).toBe(-1);
    expect(body.hops[0]?.hop_index).toBe(0);
    expect(body.hops[0]).not.toHaveProperty('tunnel_credential');
    expect(body.hops[0]?.scheme).toBe('tls');
    expect(Object.keys(body).sort()).not.toContain('link_mode');
    expect(Object.keys(body).sort()).not.toContain('port_mode');
    expect(Object.keys(body).sort()).not.toContain('lifecycle_state');
    expect(Object.keys(body).sort()).not.toContain('traffic_used_bytes');
  });
  it('never submits a managed hop or its credentials through the ordinary editor', () => {
    const f = validForm();
    const local = { ...emptyHop(), node_id: NODE, proof: 'invalid', grant_id: NODE, tunnel_credential: 'invalid' };
    f.hops = [local];
    const hop = buildCreatePayload(f).hops[0];
    for (const key of ['grant_id', 'proof', 'tunnel_credential']) expect(hop).not.toHaveProperty(key);
    f.hops = [{ ...local, origin: 'peer' }];
    expect(() => buildCreatePayload(f)).toThrow(/local hops/);
  });
  it('omits empty optionals and credentials', () => {
    const body = buildCreatePayload(validForm());
    expect(body.multiplier_override_bps).toBeUndefined();
    expect(body.ingress_group_id).toBeUndefined();
    expect(body.hops).toEqual([]);
    expect(body.guard.max_concurrent_conns).toBe(0);
  });
  it('update payload drops workspace_id', () => {
    const body = buildUpdatePayload(validForm(), emptyRouteForm());
    expect('workspace_id' in body).toBe(false);
  });
  it('sends only changed listener, tag and directional rate settings', () => {
    const opened = { ...validForm(), port_mode: 'custom' as const, listen_port_start: '8443',
      listen_port_end: '8443', tags_text: 'one, two', bandwidth_up_bps: '5000', bandwidth_down_bps: '6000' };
    expect(buildUpdatePayload({ ...opened, listen_port_end: '8444', tags_text: '', bandwidth_up_bps: '0' }, opened))
      .toEqual({ listen_port_end: 8444, matcher_value: '8443-8444', tags: [], bandwidth_up_bps: 0 });
    expect(buildUpdatePayload({ ...opened, listen_port_end: '', bandwidth_down_bps: ' 6000 ' }, opened)).toEqual({});
  });
  it.each(['max_concurrent_conns_override', 'max_concurrent_per_ip_override'] as const)(
    'validates and round-trips optional %s on creation and edit', field => {
      const opened = { ...validForm(), [field]: '42' };
      for (const value of ['ten', '-1', '1.5', '1e2', '2147483648', '9007199254740992']) {
        expect(validateRouteForm({ ...opened, [field]: value }, 'admin')[field]).toBe('overrideRange');
      }
      for (const value of ['', '   ', '0', '2147483647']) {
        const edit = { ...opened, [field]: value };
        expect(validateRouteForm(edit, 'admin')).toEqual({});
        const create = buildCreatePayload(edit);
        const patch = buildUpdatePayload(edit, opened);
        const expected = value.trim() ? Number(value) : undefined;
        expect(create[field]).toBe(expected);
        expect(patch[field]).toBe(expected ?? null);
        const saved: RouteResponse = { ...create, id: 'r', lifecycle_state: 'active', traffic_used_bytes: 0 };
        expect(routeFormFromResponse(saved)[field]).toBe(value.trim());
      }
    },
  );
  it('derives port matcher_value from custom range; auto sends empty (B3)', () => {
    const f = validForm();
    expect(deriveMatcherValue(f)).toBe(''); // auto+port: server allocates only on empty
    expect(validateRouteForm({ ...f, matcher_value: '' }, 'admin').matcher_value).toBeUndefined();
    f.port_mode = 'custom';
    f.listen_port_start = '8000';
    f.listen_port_end = '8010';
    expect(deriveMatcherValue(f)).toBe('8000-8010');
    f.listen_port_end = '8000';
    expect(deriveMatcherValue(f)).toBe('8000');
    f.matcher_value = 'not-a-port';
    expect(validateRouteForm(f, 'admin').matcher_value).toBe('matcherRange');
  });
  it('projects only editable fields for a saved hop', () => {
    const r = {
      id: 'x', workspace_id: WS, remark: '', tags: [], sort_order: 0, lifecycle_state: 'active',
      protocol: 'tcp', matcher_type: 'port', matcher_value: '8443', port_map_mode: 'one_to_one', direction: 'forward',
      hops: [{ hop_index: 0, node_id: NODE, scheme: 'tls', endpoint: 'h:1', via_endpoint: '', server_name: '', pinned_spki_sha256: '', origin: 'local' }],
      targets: [{ host: '127.0.0.1', port: 80, weight: 1, dns_policy: 'prefer_v4', allow_private_lan: false }],
      dns_policy: 'prefer_v4', inbound_proxy_protocol: 'off', outbound_proxy_protocol: 'off', trusted_proxies: [],
      guard: { block_port_25: false, block_ssrf_private: false, src_allow_cidrs: [], src_deny_cidrs: [], require_tls: false, block_plain_http: false, peek_timeout_ms: 0, max_concurrent_conns: 0, max_concurrent_per_ip: 0, sni_whitelist: [], sni_blacklist: [], block_http_bittorrent: false },
      rate_limit: { default_rate_bps: 0, burst_bytes: 0, max_conns: 0 }, traffic_used_bytes: 0, traffic_reset_cycle: 'none',
      listen_port_start: 8443, listen_port_end: 8443,
    } as unknown as RouteResponse;
    const f = routeFormFromResponse(r);
    expect(f.hops[0]).not.toHaveProperty('tunnel_credential');
    expect(f.link_mode).toBe('single');
    expect(f.port_mode).toBe('custom');
  });
});

describe('billing formula (base*M*K/1e8)', () => {
  it('rounds half-up with BigInt', () => {
    expect(billedBytes(1_000_000, 10_000, 10_000)).toBe(1_000_000);
    expect(billedBytes(1_000_000, 20_000, 10_000)).toBe(2_000_000);
    expect(billedBytes(1_000_000, 0, 10_000)).toBe(0);
    expect(billedBytes(3, 10_000, 10_000)).toBe(3);
    expect(billedBytes(1, 5000, 10_000)).toBe(1); // 0.5 rounds half-up to 1
  });
  it('combines multipliers per mode and override replaces', () => {
    expect(combineMultiplierBps('ingress_only', [20_000, 30_000])).toBe(20_000);
    expect(combineMultiplierBps('sum', [10_000, 5_000])).toBe(15_000);
    expect(combineMultiplierBps('product', [20_000, 20_000])).toBe(40_000);
    expect(effectiveMultiplierBps(0, 20_000)).toBe(0);
    expect(effectiveMultiplierBps(null, 20_000)).toBe(20_000);
    expect(effectiveMultiplierBps(undefined, null)).toBeNull();
  });
  it('converts ×↔bps', () => {
    expect(multiplierBpsFromText('1.5')).toBe(15_000);
    expect(multiplierBpsFromText('0')).toBe(0);
    expect(multiplierBpsFromText('')).toBeNull();
    expect(multiplierBpsFromText('-1')).toBe(-1);
  });
});

describe('address helpers', () => {
  const route = { ingress_group_id: 'group', pinned_ingress_node_id: NODE, listen_port_start: 8443 } as unknown as RouteResponse;
  const groupWith = (public_addrs: unknown): NodeGroupResponse => ({
    id: 'group', name: 'group', role: 'ingress', public_addrs, billing_direction: 'both_sum',
    multiplier_mode: 'ingress_only', multiplier_bps: 10_000, overhead_factor_bps: 10_000, allow_private_targets: false,
  });
  const unrelated = { id: 'other', public_addrs: ['9.9.9.9/32'] };
  const pinnedWith = (public_addrs: unknown) => [unrelated, { id: NODE, public_addrs }];

  it('extracts first public addr defensively', () => {
    expect(firstPublicAddr('edge.example.com')).toBeNull();
    expect(firstPublicAddr(['a.example.com', 'b.example.com'])).toBe('a.example.com');
    expect(firstPublicAddr({ addr: 'x.example.com' })).toBeNull();
    expect(firstPublicAddr([['nested']])).toBeNull();
    expect(firstPublicAddr(null)).toBeNull();
    expect(firstPublicAddr(42)).toBeNull();
    expect(formatHostPort('2001:db8::1', 8443)).toBe('[2001:db8::1]:8443');
  });

  it.each([
    ['198.51.100.7/32', '198.51.100.7:8443', '198.51.100.7/32:8443'],
    ['2001:DB8::7/128', '[2001:DB8::7]:8443', '[2001:DB8::7/128]:8443'],
    ['::fFfF:192.0.2.10/128', '[::fFfF:192.0.2.10]:8443', '[::fFfF:192.0.2.10/128]:8443'],
  ])('formats %s for display and the port table from the group or pinned node', (cidr, display, original) => {
    const group = groupWith([' ', cidr, 'later.example.invalid']);
    const otherPinned = pinnedWith(['pinned.example.invalid']);
    expect(routeDisplayAddress(route, [group], otherPinned)).toBe(display);
    expect(routePortTableAddress(route, [group], otherPinned)).toBe(display);
    const onlyPinned = pinnedWith([cidr]);
    const emptyGroup = groupWith([]);
    expect(routeDisplayAddress(route, [emptyGroup], onlyPinned)).toBe(display);
    expect(routePortTableAddress(route, [emptyGroup], onlyPinned)).toBe(display);
    expect(formatHostPort(cidr, 8443)).toBe(original);
  });

  it.each([
    'Edge.Example.COM.', '198.51.100.7', '2001:DB8::7', '[2001:DB8::7]',
    '198.51.100.7/31', '2001:db8::/64', '198.51.100.7/128', '2001:db8::7/32',
    'edge.example.com/32', 'https://198.51.100.7/32', '198.51.100.7/32/path',
    '256.51.100.7/32', '198.051.100.7/32', '198.51.100.7 /32', '198.51.100.7/032',
    '2001:::7/128', '[2001:db8::7]/128', 'fe80::1%eth0/128',
    '::ffff:198.051.100.7/128', '198.51.100.7::/128',
  ])('preserves non-host-route address text %s for display and the port table', (addr) => {
    const original = formatHostPort(addr, 8443);
    const groups = [groupWith([addr])];
    const otherPinned = pinnedWith(['192.0.2.10/32']);
    const onlyPinned = pinnedWith([addr]);
    expect(routeDisplayAddress(route, groups, otherPinned)).toBe(original);
    expect(routePortTableAddress(route, groups, otherPinned)).toBe(original);
    expect(routeDisplayAddress(route, [], onlyPinned)).toBe(original);
    expect(routePortTableAddress(route, [], onlyPinned)).toBe(original);
  });

  it('keeps the listen fallback when neither authorized source supplies an address', () => {
    expect(routeDisplayAddress(route, [], [unrelated])).toBe(':8443');
    expect(routePortTableAddress(route, [], [unrelated])).toBe(':8443');
    expect(routePortTableAddress({ ...route, listen_port_end: 8445 }, [], [unrelated])).toBe(':8443-8445');
    const noPort = { ...route, pinned_ingress_node_id: undefined, listen_port_start: 0 };
    expect(routeDisplayAddress(noPort, [], [unrelated])).toBeNull();
    expect(routePortTableAddress(noPort, [], [unrelated])).toBeNull();
  });
});

describe('fix round 1 (B2/B4/N1/N3 + stored edit values)', () => {
  const grp = (id: string, role: string, multiplier_bps: number, mode: NodeGroupResponse['multiplier_mode'] = 'sum'): NodeGroupResponse => ({
    id, name: id, role, billing_direction: 'both_sum', multiplier_mode: mode, multiplier_bps,
    overhead_factor_bps: 10_000, allow_private_targets: false,
  });
  const hop = (node_id: string) => ({
    node_id, scheme: 'tls' as const, endpoint: 'h.example.com:8443', via_endpoint: '', server_name: '',
    pinned_spki_sha256: '', origin: 'local' as const,
  });
  it('B4: rejects >1 target; N3: endpoint grammar + via length', () => {
    const f = validForm();
    f.targets = [f.targets[0]!, { ...f.targets[0]! }];
    expect(validateRouteForm(f, 'admin').targets).toBe('maxTargets');
    expect(validateRouteForm(f, 'portal', () => ({})).targets).toBe('maxTargets');
    expect(validateRouteForm(f, 'admin', () => ({ targets: 'incompatible' })).targets).toBe('incompatible');
    expect(validateRouteForm(f, 'admin', () => ({})).targets).toBeUndefined();
    const ordered = { ...f, targets: [f.targets[0]!, { ...f.targets[1]!, port: '0' }] };
    expect(validateRouteForm(ordered, 'admin', () => ({}))['targets.1.port']).toBe('port');
    expect(isValidEndpoint('h.example.com:8443')).toBe(true);
    expect(isValidEndpoint('h.example.com')).toBe(false);
    expect(isValidEndpoint('h.example.com:70000')).toBe(false);
    expect(isValidEndpoint('[2001:db8::1]:8443')).toBe(true);
    const g = validForm();
    g.hops = [{ ...hop(NODE), endpoint: 'bare-host' }];
    expect(validateRouteForm(g, 'admin')['hops.0.endpoint']).toBe('endpoint');
    g.hops = [{ ...hop(NODE), via_endpoint: 'x'.repeat(513) }];
    expect(validateRouteForm(g, 'admin')['hops.0.via_endpoint']).toBe('viaTooLong');
  });
  it('B2: resolves all leg factors (sum/product), smallest eligible group wins', () => {
    const ingress = grp('00000000-0000-4000-8000-000000000001', 'ingress', 10_000, 'sum');
    const relay = grp('00000000-0000-4000-8000-000000000002', 'relay', 5_000);
    const egress = grp('00000000-0000-4000-8000-000000000003', 'egress', 0);
    const f = validForm();
    f.ingress_group_id = ingress.id;
    const n1 = '33333333-3333-4333-8333-333333333333';
    const n2 = '44444444-4444-8444-8444-444444444444';
    f.hops = [hop(n1), hop(n2)];
    const members = [
      { group_id: relay.id, node_id: n1 }, { group_id: egress.id, node_id: n1 },
      { group_id: egress.id, node_id: n2 },
    ];
    const sum = billingFactors(f, ingress, { allGroups: [ingress, relay, egress], members });
    // last hop n2: egress(0); first hop n1: relay(5000) wins over egress by smaller id? relay id ...002 < egress ...003
    expect(sum).toMatchObject({ effectiveBps: 15_000, exact: true, source: 'group' });
    const productIngress = grp(ingress.id, 'ingress', 20_000, 'product');
    const unresolved = billingFactors(f, productIngress, { allGroups: [productIngress], members: [] });
    expect(unresolved.exact).toBe(false);
    expect(unresolved.estimateBps).toBe(20_000);
    expect(unresolved.mayBeFree).toBe(true);
    const ingressOnly = grp(ingress.id, 'ingress', 10_000, 'ingress_only');
    const exact = billingFactors(f, ingressOnly, { allGroups: [ingressOnly], members: [] });
    expect(exact).toMatchObject({ effectiveBps: 10_000, exact: true }); // ingress_only ignores trailing leg factors
  });
  it('R2: sum-mode unresolved estimate arms mayBeFree only when estimate is 0', () => {
    const f = validForm();
    f.hops = [hop(NODE)];
    const zeroSum = grp('00000000-0000-4000-8000-000000000001', 'ingress', 0, 'sum');
    const unresolvedZero = billingFactors(f, zeroSum, { allGroups: [zeroSum], members: [] });
    expect(unresolvedZero).toMatchObject({ estimateBps: 0, mayBeFree: true, exact: false });
    const nonzeroSum = grp(zeroSum.id, 'ingress', 10_000, 'sum');
    const unresolvedNonzero = billingFactors(f, nonzeroSum, { allGroups: [nonzeroSum], members: [] });
    expect(unresolvedNonzero).toMatchObject({ estimateBps: 10_000, mayBeFree: false, exact: false });
  });
  it('clearing the multiplier restores group billing', () => {
    const f = validForm();
    const ingress = grp('00000000-0000-4000-8000-000000000001', 'ingress', 20_000, 'sum');
    expect(billingFactors(f, ingress).effectiveBps).toBe(20_000);
    const blank = billingFactors(f, null);
    expect(blank.effectiveBps).toBeNull();
  });
  it('N1: no arbitrary nodes[0] address fallback', () => {
    const route = {
      ingress_group_id: null, pinned_ingress_node_id: null, listen_port_start: 8443,
    } as unknown as RouteResponse;
    const nodes = [{ id: NODE, public_addrs: ['wrong.example.com'] }];
    expect(routeDisplayAddress(route, [], nodes)).toBe(':8443');
    const pinned = { ...route, pinned_ingress_node_id: NODE } as unknown as RouteResponse;
    expect(routeDisplayAddress(pinned, [], nodes)).toBe('wrong.example.com:8443');
  });
});

it('clears the saved bind address when switching to a pool, without changing untouched fields', () => {
  const opened = { ...validForm(), egress_bind_ip_override: '192.0.2.1',
    traffic_limit_bytes: '0', bandwidth_down_bps: '3000', external_ref: 'keep' };
  const targets = [...opened.targets, { ...opened.targets[0], host: 'example.net' }];
  const form = { ...opened, targets, egress_bind_ip_override: '', traffic_limit_bytes: '', bandwidth_down_bps: '0' };
  expect(buildUpdatePayload(form, opened)).toEqual({
    targets: buildCreatePayload(form).targets, egress_bind_ip_override: null,
    traffic_limit_bytes: null, bandwidth_down_bps: 0,
  });
});

describe('guard choices survive creation and editing', () => {
  it.each([
    { reject_empty_sni: true, allow_http_websocket: false, block_plain_http: false },
    { reject_empty_sni: false, allow_http_websocket: true, block_plain_http: true },
  ])('keeps the configured handshake policy for %o', flags => {
    const form = validForm();
    form.guard_reject_empty_sni = flags.reject_empty_sni;
    form.guard_allow_http_websocket = flags.allow_http_websocket;
    form.guard_block_plain_http = flags.block_plain_http;
    const request = buildCreatePayload(form);
    expect(request.guard).toMatchObject(flags);
    const opened = routeFormFromResponse({ ...request, id: WS } as RouteResponse);
    expect(buildCreatePayload(opened).guard).toMatchObject(flags);
  });
});
