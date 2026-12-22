import type { PathInventory } from './paths/inventory';
import { INBOUND_PP, OUTBOUND_PP } from './proxyProtocol';
import { multiplierBpsFromText } from './billing';
import type { RouteResponse } from './routesApi';
import { isValidIpv4, isValidIpv6 } from './ipLiteral';
import { MAX_HOPS, MAX_PORT_SPAN, NIL_UUID, type RouteFormState } from './routeForm';

export { isValidIpv4, isValidIpv6 };

/** Primitive validators + full-form validation mirror (server is authority). */
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function isUuid(v: string): boolean { return UUID_RE.test(v.trim()); }
export function isStrictInt(v: string): boolean { return /^-?\d+$/.test(v.trim()); }
export function parseUint(v: string): number | null {
  const s = v.trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : null;
}
export function isValidIp(v: string): boolean { return isValidIpv4(v) || isValidIpv6(v); }
export function isValidCidrOrIp(v: string): boolean {
  const s = v.trim();
  const slash = s.indexOf('/');
  if (slash < 0) return isValidIp(s);
  const ip = s.slice(0, slash);
  const prefix = s.slice(slash + 1);
  if (!/^\d+$/.test(prefix)) return false;
  const n = Number(prefix);
  if (isValidIpv4(ip)) return n <= 32;
  if (isValidIpv6(ip)) return n <= 128;
  return false;
}
export function normalizeHostname(v: string): string {
  return v.trim().toLowerCase().replace(/\.$/, '');
}
export function isValidHostname(v: string): boolean {
  const s = normalizeHostname(v);
  if (!s || s.length > 253) return false;
  return s.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}
export function isValidHost(v: string): boolean {
  const s = v.trim();
  if (s.startsWith('[') && s.endsWith(']')) return isValidIpv6(s.slice(1, -1));
  return isValidIp(s) || isValidHostname(s);
}
export function isSpkiPin(v: string): boolean { return v.trim() === '' || /^[0-9a-f]{64}$/.test(v.trim()); }

export interface ParsedLines { values: string[]; invalidIndexes: number[] }
export function parseOnePerLine(text: string): string[] {
  return text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}
export function parseCidrList(text: string): ParsedLines {
  const raw = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const values: string[] = [];
  const invalidIndexes: number[] = [];
  raw.forEach((entry, i) => {
    if (!isValidCidrOrIp(entry)) invalidIndexes.push(i);
    else if (!values.includes(entry)) values.push(entry);
  });
  return { values, invalidIndexes };
}
function isSniName(name: string): boolean {
  return !name.endsWith('.') && !isValidIp(name) && isValidHostname(name);
}

export function parseHostnameList(text: string): ParsedLines {
  const raw = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const values: string[] = [];
  const invalidIndexes: number[] = [];
  raw.forEach((entry, i) => {
    const h = normalizeHostname(entry);
    if (!isSniName(entry)) invalidIndexes.push(i);
    else if (!values.includes(h)) values.push(h);
  });
  return { values, invalidIndexes };
}
export function parseTags(text: string): string[] {
  const out: string[] = [];
  for (const part of text.split(',')) {
    const t = part.trim();
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}
export function portSpan(start: string, end: string): number | null {
  const s = parseUint(start);
  const e = parseUint(end);
  if (s == null || e == null || e < s) return null;
  return e - s + 1;
}

export function targetPortIssue(port: string, form?: RouteFormState) {
  const start = parseUint(port);
  if (start == null || start < 1 || start > 65535) return 'port';
  const span = form?.port_mode === 'custom' && form.port_map_mode === 'one_to_one'
    ? (portSpan(form.listen_port_start, form.listen_port_end) ?? 1) : 1;
  const end = start + span - 1;
  if (start <= 25 && end >= 25) return 'blockedPort';
  if (end > 65535) return 'targetOverflow';
}


/** Mirror landed `endpoint.rs valid_endpoint`: no whitespace, host non-empty (brackets stripped), port 1..65535 after last ':'. */
export function isValidEndpoint(v: string): boolean {
  const s = v.trim();
  if (!s || /\s/.test(s)) return false;
  const idx = s.lastIndexOf(':');
  if (idx < 0) return false;
  const host = s.slice(0, idx).trim().replace(/^\[/, '').replace(/\]$/, '');
  const port = s.slice(idx + 1);
  return host.length > 0 && /^\d+$/.test(port) && Number(port) >= 1 && Number(port) <= 65535;
}
/** Port/range grammar mirror (`ports.rs parse_port_range`): `8443` or `8000-8010`, each 1..65535, start<=end. */
export function isValidPortRangeText(v: string): boolean {
  const s = v.trim();
  const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(s);
  if (!m) return false;
  const a = Number(m[1]);
  const b = m[2] === undefined ? a : Number(m[2]);
  return a >= 1 && b <= 65535 && b >= a;
}
export function requiresUdpIp(form: RouteFormState) {
  return !form.hops.length && (form.protocol === 'udp' || form.protocol === 'tcp_udp');
}

export const NATIVE_TRANSPORTS = ['tls', 'wss', 'cdn_wss'] as const;

/** A WebSocket endpoint can have an HTTP path and query after the authority.
 * Never interpret another scheme, a fragment or user info as a dial target. */
export function hopAuthority(value: string, scheme: string): string {
  if (scheme !== 'wss' && scheme !== 'cdn_wss') return value;
  if (value.length > 512 || /[^!-~]|[#|]/.test(value)) return '';
  const [authority] = value.split('/', 1);
  if (!isValidEndpoint(authority)) return '';
  const host = authority.slice(0, authority.lastIndexOf(':'));
  return (!host.includes(':') || host.startsWith('[')) && isValidHost(host) ? authority : '';
}
export function nativeTransport(transport: string) {
  return NATIVE_TRANSPORTS.some(name => name === transport);
}

export function hopLimit(form: RouteFormState, configured?: number, initial?: RouteResponse | null) {
  if (!configured || !Number.isSafeInteger(configured) || configured < 1) return MAX_HOPS;
  const fixed = form.direction === 'forward' && form.matcher_type === 'port'
    && (form.protocol === 'tcp' || form.protocol === 'udp') && form.targets.length === 1
    && localHops(form, initial);
  return fixed ? configured : MAX_HOPS;
}

export function localHops(form: RouteFormState, initial?: RouteResponse | null) {
  return form.hops.every(h => nativeTransport(h.scheme) && h.origin === 'local')
    && !initial?.hops?.some(h => h.grant_id || 'proof' in h || 'tunnel_credential' in h);
}

// Mirror services/route/streams.rs. A direct rule has its own address and
// protocol requirements. Never change a listener protocol on the user's behalf.
function reverseShape(form: RouteFormState, transports: readonly RegisteredTransport[]) {
  const [exit] = form.hops;
  return !!form.ingress_group_id && !!form.pinned_ingress_node_id && form.hops.length === 1
    && isUuid(exit.node_id) && exit.node_id !== NIL_UUID && exit.node_id !== form.pinned_ingress_node_id && exit.origin === 'local'
    && (exit.scheme === 'tls' || transports.some(t => t.scheme === exit.scheme && t.supportsReverse))
    && !exit.via_endpoint && !exit.pinned_spki_sha256
    && form.matcher_type === 'port' && form.protocol !== 'tcp_udp' && form.targets.length === 1;
}

type RegisteredTransport = { scheme: string; supportsUdp?: boolean; supportsReverse?: boolean };

export function udpTunnelIssue(
  form: RouteFormState, initial?: RouteResponse | null, transports: readonly RegisteredTransport[] = [],
) {
  if (!form.hops.length || form.protocol === 'tcp') return null;
  const [leg] = form.hops;
  const registered = form.hops.length === 1 && leg.origin === 'local' && !leg.via_endpoint
    && !initial?.hops?.some(h => h.grant_id || 'proof' in h || 'tunnel_credential' in h)
    && transports.some(t => t.scheme === leg.scheme && t.supportsUdp);
  if (form.protocol !== 'udp' || form.matcher_type !== 'port' || (form.direction !== 'forward' && !reverseShape(form, transports))
    || (!localHops(form, initial) && !registered)) return 'errors.mode';
  if (form.targets.length !== 1) return 'errors.udpOptions';
  return null;
}

export const MAX_VIA_ENDPOINT_LEN = 512;
/** Returns field→error-code map (codes map to `validation.*` locale keys). Empty = valid. */
export function validateRouteForm(
  form: RouteFormState, variant: 'admin' | 'portal',
  validateMultiple?: (form: RouteFormState) => Record<string, string>,
  initial?: RouteResponse | null,
  transports: readonly RegisteredTransport[] = [],
  inventory?: Pick<PathInventory, 'pathEditor' | 'maxHops'>,
  portSpanLimit = MAX_PORT_SPAN,
): Record<string, string> {
  const errors: Record<string, string> = {};
  const set = (field: string, code: string) => { errors[field] = code; };
  if (!isUuid(form.workspace_id)) set('workspace_id', 'uuid');
  if (form.ingress_group_id && !isUuid(form.ingress_group_id)) set('ingress_group_id', 'uuid');
  if (form.pinned_ingress_node_id && !isUuid(form.pinned_ingress_node_id)) set('pinned_ingress_node_id', 'uuid');
  if (!isStrictInt(form.sort_order)) set('sort_order', 'integer');

  if (form.direction !== 'forward' && !reverseShape(form, transports)) set('direction', 'forwardOnly');
  if (form.matcher_type === 'tls_sni') {
    if (form.protocol !== 'tcp' || form.direction !== 'forward' || form.hops.length || form.targets.length !== 1) {
      set('matcher_type', 'sniMode');
    }
    if (!form.matcher_value.trim()) set('matcher_value', 'required');
    else if (!isSniName(form.matcher_value.trim())) set('matcher_value', 'sniName');
  } else if (form.matcher_type !== 'port') set('matcher_type', 'checkValue');
  if (form.port_mode === 'custom') {
    const s = parseUint(form.listen_port_start);
    const e = form.listen_port_end.trim() ? parseUint(form.listen_port_end) : s;
    if (s == null || s < 1 || s > 65535) set('listen_port_start', 'portRange');
    else if (e == null || e < 1 || e > 65535) set('listen_port_end', 'portRange');
    else if (e < s) set('listen_port_end', 'portOrder');
    else if (e - s + 1 > (variant === 'admin' ? portSpanLimit : MAX_PORT_SPAN)) set('listen_port_end', 'portSpan');
    // Explicit matcher text must parse as port/range (B3); empty derives from the range.
    if (form.matcher_type === 'port' && form.matcher_value.trim() && !isValidPortRangeText(form.matcher_value)) set('matcher_value', 'matcherRange');
  }
  // port + auto: matcher_value sent empty — allocation happens server-side only on empty (B3).

  if (udpTunnelIssue(form, initial, transports)) set('protocol', 'udpTunnel');
  const pathEditor = inventory?.pathEditor;
  const limit = variant === 'admin' ? hopLimit(form, inventory?.maxHops, initial) : MAX_HOPS;
  if (form.hops.length > limit) set('hops', 'maxHops');
  const custom = pathEditor && variant === 'admin' && form.hops.some(h => h.scheme === pathEditor.scheme)
    && !pathEditor.formIssue(form);
  form.hops.forEach((hop, i) => {
    if (form.direction === 'reverse') return;
    if (hop.extension !== undefined) {
      if (variant !== 'admin' || !pathEditor?.hop) set(`hops.${i}.scheme`, 'hopScheme');
      return;
    }
    if (!(custom && hop.scheme === pathEditor.scheme) && !nativeTransport(hop.scheme) && !transports.some(t => t.scheme === hop.scheme)) set(`hops.${i}.scheme`, 'hopScheme');
    if (!hop.endpoint.trim()) set(`hops.${i}.endpoint`, 'required');
    else if (!isValidEndpoint(hopAuthority(hop.endpoint, hop.scheme))) set(`hops.${i}.endpoint`, 'endpoint');
    if (hop.via_endpoint.trim().length > MAX_VIA_ENDPOINT_LEN) set(`hops.${i}.via_endpoint`, 'viaTooLong');
    if (!hop.node_id.trim() || hop.node_id.trim() === NIL_UUID) set(`hops.${i}.node_id`, 'required');
    else if (!isUuid(hop.node_id)) set(`hops.${i}.node_id`, 'uuid');
    if (hop.pinned_spki_sha256.trim() && !isSpkiPin(hop.pinned_spki_sha256)) set(`hops.${i}.pinned_spki_sha256`, 'spki');
  });
  const nodeIds = form.hops.filter(h => h.extension === undefined).map((h) => h.node_id.trim()).filter(Boolean);
  if (new Set(nodeIds).size !== nodeIds.length && !errors.hops) set('hops', 'duplicateNode');

  if (form.targets.length === 0) set('targets', 'required');
  else if (form.targets.length > 1) {
    if (variant === 'admin' && validateMultiple) Object.assign(errors, validateMultiple(form));
    else set('targets', 'maxTargets');
  }
  form.targets.forEach((t, i) => {
    if (!isValidHost(t.host)) set(`targets.${i}.host`, 'host');
    else if (requiresUdpIp(form) && !isValidIp(t.host)) set(`targets.${i}.host`, 'udpIp');
    const issue = targetPortIssue(t.port, form);
    if (issue) set(`targets.${i}.port`, issue);
    const w = parseUint(t.weight);
    if (w == null || w < 1) set(`targets.${i}.weight`, 'positiveInt');
  });

  const trusted = parseCidrList(form.trusted_proxies_text);
  if (trusted.invalidIndexes.length) set('trusted_proxies_text', 'cidrList');
  else if (form.inbound_proxy_protocol !== 'off' && !trusted.values.length) set('trusted_proxies_text', 'proxySource');
  if (!INBOUND_PP.includes(form.inbound_proxy_protocol)) set('inbound_proxy_protocol', 'checkValue');
  if (!OUTBOUND_PP.includes(form.outbound_proxy_protocol)) set('outbound_proxy_protocol', 'checkValue');
  // Keep the selected version visible when switching protocol, so the user resolves conflicts explicitly.
  if (form.protocol !== 'tcp') {
    if (form.inbound_proxy_protocol === 'v1') set('inbound_proxy_protocol', 'udpProxyV2');
    if (form.outbound_proxy_protocol === 'v1') set('outbound_proxy_protocol', 'udpOutboundV2');
  }
  if (parseCidrList(form.guard_src_allow_text).invalidIndexes.length) set('guard_src_allow_text', 'cidrList');
  if (parseCidrList(form.guard_src_deny_text).invalidIndexes.length) set('guard_src_deny_text', 'cidrList');
  const allow = parseHostnameList(form.guard_sni_whitelist_text);
  const deny = parseHostnameList(form.guard_sni_blacklist_text);
  for (const [field, list] of [['guard_sni_whitelist_text', allow], ['guard_sni_blacklist_text', deny]] as const) {
    if (list.invalidIndexes.length) set(field, 'sniName');
    else if (list.values.length && (form.protocol !== 'tcp' || form.targets.length !== 1)) set(field, 'sniGuardMode');
  }
  if (form.matcher_type === 'tls_sni' && !errors.matcher_value) {
    const name = normalizeHostname(form.matcher_value);
    if (deny.values.includes(name)) set('matcher_value', 'sniBlocked');
    else if (allow.values.length && !allow.values.includes(name)) set('matcher_value', 'sniNotAllowed');
  }
  if (!errors.guard_sni_blacklist_text && allow.values.length && allow.values.every(host => deny.values.includes(host)))
    set('guard_sni_blacklist_text', 'sniDenied');
  for (const [field, v] of [
    ['guard_peek_timeout_ms', form.guard_peek_timeout_ms], ['guard_max_concurrent_conns', form.guard_max_concurrent_conns],
    ['guard_max_concurrent_per_ip', form.guard_max_concurrent_per_ip], ['default_rate_bps', form.default_rate_bps],
    ['rate_burst_bytes', form.rate_burst_bytes], ['rate_max_conns', form.rate_max_conns],
  ] as const) {
    if (parseUint(v) == null) set(field, 'unsignedInt');
  }
  if (form.listen_ip_override.trim() && !isValidIp(form.listen_ip_override)) set('listen_ip_override', 'ip');
  if (form.egress_bind_ip_override.trim() && !isValidIp(form.egress_bind_ip_override)) set('egress_bind_ip_override', 'ip');
  for (const field of ['max_concurrent_conns_override', 'max_concurrent_per_ip_override'] as const) {
    if (!form[field].trim()) continue;
    const value = parseUint(form[field]);
    if (value == null || value > 2_147_483_647) set(field, 'overrideRange');
  }
  for (const [field, v] of [['tcp_idle_timeout_secs', form.tcp_idle_timeout_secs], ['udp_idle_timeout_secs', form.udp_idle_timeout_secs]] as const) {
    if (v.trim() && (parseUint(v) == null || parseUint(v) === 0)) set(field, 'positiveInt');
  }
  const mult = multiplierBpsFromText(form.multiplier_override_text);
  if (mult != null && mult < 0) set('multiplier_override_text', 'multiplier');
  if (form.traffic_limit_bytes.trim() && parseUint(form.traffic_limit_bytes) == null) set('traffic_limit_bytes', 'unsignedInt');
  if (form.traffic_alert_pct.trim()) {
    const n = parseUint(form.traffic_alert_pct);
    if (n == null || n < 1 || n > 100) set('traffic_alert_pct', 'percent');
  }
  for (const [field, v] of [
    ['bandwidth_up_bps', form.bandwidth_up_bps], ['bandwidth_down_bps', form.bandwidth_down_bps],
  ] as const) {
    if (v.trim() && parseUint(v) == null) set(field, 'unsignedInt');
  }
  if (form.expires_at && Number.isNaN(new Date(form.expires_at).getTime())) set('expires_at', 'datetime');
  void variant;
  return errors;
}
