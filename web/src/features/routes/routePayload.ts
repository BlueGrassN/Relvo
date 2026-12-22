import type { RouteHopEditor } from '../../app/plugins';
import { multiplierBpsFromText } from './billing';
import {
  normalizeHostname,
  parseCidrList,
  parseHostnameList,
  parseTags,
  parseUint,
  type HopForm,
  type RouteFormState,
} from './routeForm';
import type {
  GuardDto,
  HopWrite,
  RateLimitDto,
  RouteCreateRequest,
  RouteUpdateRequest,
  TargetDto,
} from './routesApi';

/**
 * Field-by-field payload builders for the deny_unknown_fields DTOs —
 * never spread form/response state. Optional blanks are omitted.
 */
export function deriveMatcherValue(form: RouteFormState): string {
  if (form.matcher_type === 'tls_sni') return normalizeHostname(form.matcher_value);
  // B3: port+auto must send "" — server allocates only on empty matcher.
  if (form.port_mode === 'auto') return '';
  const s = form.listen_port_start.trim();
  const e = form.listen_port_end.trim();
  return s && e && s !== e ? `${s}-${e}` : s;
}

function buildHop(h: HopForm, index: number): HopWrite {
  if (h.origin !== 'local') throw new Error('Only local hops can be configured here');
  return {
    hop_index: index,
    node_id: h.node_id.trim(),
    scheme: h.scheme,
    endpoint: h.endpoint.trim(),
    via_endpoint: h.via_endpoint.trim(),
    server_name: h.server_name.trim(),
    pinned_spki_sha256: h.pinned_spki_sha256.trim().toLowerCase(),
    origin: h.origin,
  };
}
function buildGuard(f: RouteFormState): GuardDto {
  return {
    block_port_25: f.guard_block_port_25, block_ssrf_private: f.guard_block_ssrf_private,
    src_allow_cidrs: parseCidrList(f.guard_src_allow_text).values,
    src_deny_cidrs: parseCidrList(f.guard_src_deny_text).values,
    reject_empty_sni: f.guard_reject_empty_sni, allow_http_websocket: f.guard_allow_http_websocket,
    require_tls: f.guard_require_tls, block_plain_http: f.guard_block_plain_http,
    peek_timeout_ms: parseUint(f.guard_peek_timeout_ms) ?? 0,
    max_concurrent_conns: parseUint(f.guard_max_concurrent_conns) ?? 0,
    max_concurrent_per_ip: parseUint(f.guard_max_concurrent_per_ip) ?? 0,
    sni_whitelist: parseHostnameList(f.guard_sni_whitelist_text).values,
    sni_blacklist: parseHostnameList(f.guard_sni_blacklist_text).values,
    block_http_bittorrent: f.guard_block_http_bittorrent,
  };
}
function buildRateLimit(f: RouteFormState): RateLimitDto {
  return {
    default_rate_bps: parseUint(f.default_rate_bps) ?? 0,
    burst_bytes: parseUint(f.rate_burst_bytes) ?? 0,
    max_conns: parseUint(f.rate_max_conns) ?? 0,
  };
}
function buildTargets(f: RouteFormState): TargetDto[] {
  return f.targets.map((t) => ({
    host: t.host.trim(), port: parseUint(t.port) ?? 0, weight: parseUint(t.weight) ?? 1,
    dns_policy: t.dns_policy || null, allow_private_lan: t.allow_private_lan,
  }));
}
function optInt(v: string): number | undefined {
  const n = parseUint(v);
  return v.trim() && n != null ? n : undefined;
}
function optStr(v: string): string | undefined {
  const s = v.trim();
  return s ? s : undefined;
}

/** Build a create payload field-by-field (`dto/route.rs` RouteCreateRequest). */
export function buildCreatePayload(f: RouteFormState, editor?: RouteHopEditor): RouteCreateRequest {
  const mult = multiplierBpsFromText(f.multiplier_override_text);
  const body: RouteCreateRequest = {
    workspace_id: f.workspace_id.trim(),
    remark: f.remark.trim(), tags: parseTags(f.tags_text), sort_order: parseInt(f.sort_order.trim(), 10) || 0,
    protocol: f.protocol, matcher_type: f.matcher_type, matcher_value: deriveMatcherValue(f),
    port_map_mode: f.port_map_mode, direction: f.direction,
    // Validation rejects over-limit paths. Truncating here would silently change the exit.
    hops: f.hops.map((hop, i) => {
      if (hop.extension === undefined) return buildHop(hop, i);
      if (!editor) throw new Error('Unavailable path editor');
      return editor.write(hop, i);
    }),
    targets: buildTargets(f), dns_policy: f.dns_policy,
    inbound_proxy_protocol: f.inbound_proxy_protocol, outbound_proxy_protocol: f.outbound_proxy_protocol,
    trusted_proxies: parseCidrList(f.trusted_proxies_text).values,
    guard: buildGuard(f), rate_limit: buildRateLimit(f), traffic_reset_cycle: f.traffic_reset_cycle,
    listen_port_start: f.port_mode === 'custom' ? (parseUint(f.listen_port_start) ?? 0) : 0,
    listen_port_end: f.port_mode === 'custom' ? (parseUint(f.listen_port_end.trim() || f.listen_port_start) ?? 0) : 0,
  };
  const ingress = optStr(f.ingress_group_id);
  if (ingress) body.ingress_group_id = ingress;
  const pinned = optStr(f.pinned_ingress_node_id);
  if (pinned) body.pinned_ingress_node_id = pinned;
  const externalRef = optStr(f.external_ref);
  if (externalRef) body.external_ref = externalRef;
  const listenIp = optStr(f.listen_ip_override);
  if (listenIp) body.listen_ip_override = listenIp;
  const egressBind = optStr(f.egress_bind_ip_override);
  if (egressBind) body.egress_bind_ip_override = egressBind;
  const tcpIdle = optInt(f.tcp_idle_timeout_secs);
  if (tcpIdle !== undefined) body.tcp_idle_timeout_secs = tcpIdle;
  const udpIdle = optInt(f.udp_idle_timeout_secs);
  if (udpIdle !== undefined) body.udp_idle_timeout_secs = udpIdle;
  if (f.cutoff_mode_override) body.cutoff_mode_override = f.cutoff_mode_override;
  if (mult != null && mult >= 0) body.multiplier_override_bps = mult;
  const trafficLimit = optInt(f.traffic_limit_bytes);
  if (trafficLimit !== undefined) body.traffic_limit_bytes = trafficLimit;
  const alert = optInt(f.traffic_alert_pct);
  if (alert !== undefined) body.traffic_alert_pct = alert;
  const bwUp = optInt(f.bandwidth_up_bps);
  if (bwUp !== undefined) body.bandwidth_up_bps = bwUp;
  const bwDown = optInt(f.bandwidth_down_bps);
  if (bwDown !== undefined) body.bandwidth_down_bps = bwDown;
  const maxConns = optInt(f.max_concurrent_conns_override);
  if (maxConns !== undefined) body.max_concurrent_conns_override = maxConns;
  const maxSrc = optInt(f.max_concurrent_per_ip_override);
  if (maxSrc !== undefined) body.max_concurrent_per_ip_override = maxSrc;
  if (f.expires_at) body.expires_at = new Date(f.expires_at).toISOString();
  return body;
}

/** Compare the same normalized DTOs at the granularity accepted by the update endpoint.
 * Unedited arrays and nested objects must never replace stored values.
 * Both snapshots have the same display precision for dates and tags. */
export function buildUpdatePayload(f: RouteFormState, opened: RouteFormState, editor?: RouteHopEditor): RouteUpdateRequest {
  const before = buildCreatePayload(opened, editor);
  const after = buildCreatePayload(f, editor);
  const keys = new Set([...Object.keys(before), ...Object.keys(after)] as (keyof RouteCreateRequest)[]);
  const changes = [];
  for (const key of keys) {
    if (key === 'workspace_id' || (key === 'ingress_group_id' && !after[key])) continue;
    if (JSON.stringify(after[key]) !== JSON.stringify(before[key])) {
      changes.push([key, after[key] ?? null]);
    }
  }
  return Object.fromEntries(changes);
}
