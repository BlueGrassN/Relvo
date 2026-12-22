import { multiplierTextFromBps } from './billing';
import type {
  CutoffMode,
  DnsPolicy,
  MatcherType,
  NodeOrigin,
  OutboundProxyProto,
  PortMapMode,
  Protocol,
  ProxyProtoMode,
  ResetCycle,
  RouteResponse,
  TunnelDirection,
} from './routesApi';

/**
 * Route form state + defaults (pure logic; validators in
 * routeValidate.ts, payload builders in routePayload.ts, billing math
 * in billing.ts — all re-exported here for one import surface).
 */
export const MAX_HOPS = 3;
export const MAX_PORT_SPAN = 256;
export const NIL_UUID = '00000000-0000-0000-0000-000000000000';

export interface HopForm {
  extension?: unknown;
  node_id: string;
  // Form selection. Extension names only use the string on the wire.
  scheme: string;
  endpoint: string;
  via_endpoint: string;
  server_name: string;
  pinned_spki_sha256: string;
  origin: NodeOrigin;
}

export interface TargetForm {
  host: string;
  port: string;
  weight: string;
  dns_policy: DnsPolicy | '';
  allow_private_lan: boolean;
}

/** All-text form state so numeric inputs stay strictly parsed (`/^\d+$/`). */
export interface RouteFormState {
  workspace_id: string;
  ingress_group_id: string;
  pinned_ingress_node_id: string;
  external_ref: string;
  remark: string;
  tags_text: string;
  sort_order: string;
  protocol: Protocol;
  matcher_type: MatcherType;
  matcher_value: string;
  port_mode: 'auto' | 'custom';
  listen_port_start: string;
  listen_port_end: string;
  port_map_mode: PortMapMode;
  /** UI-only link choice: direct = 0 hops, single = 1, multi = 2 or more. */
  link_mode: 'direct' | 'single' | 'multi';
  direction: TunnelDirection;
  hops: HopForm[];
  targets: TargetForm[];
  dns_policy: DnsPolicy;
  listen_ip_override: string;
  egress_bind_ip_override: string;
  tcp_idle_timeout_secs: string;
  udp_idle_timeout_secs: string;
  inbound_proxy_protocol: ProxyProtoMode;
  outbound_proxy_protocol: OutboundProxyProto;
  trusted_proxies_text: string;
  guard_block_port_25: boolean;
  guard_block_ssrf_private: boolean;
  guard_src_allow_text: string;
  guard_src_deny_text: string;
  guard_require_tls: boolean;
  guard_block_plain_http: boolean;
  guard_reject_empty_sni: boolean;
  guard_allow_http_websocket: boolean;
  guard_peek_timeout_ms: string;
  guard_max_concurrent_conns: string;
  guard_max_concurrent_per_ip: string;
  guard_sni_whitelist_text: string;
  guard_sni_blacklist_text: string;
  guard_block_http_bittorrent: boolean;
  default_rate_bps: string;
  rate_burst_bytes: string;
  rate_max_conns: string;
  cutoff_mode_override: '' | CutoffMode;
  traffic_limit_bytes: string;
  traffic_reset_cycle: ResetCycle;
  traffic_alert_pct: string;
  bandwidth_up_bps: string;
  bandwidth_down_bps: string;
  max_concurrent_conns_override: string;
  max_concurrent_per_ip_override: string;
  multiplier_override_text: string;
  expires_at: string;
}

export function emptyHop(): HopForm {
  return { node_id: '', scheme: 'tls', endpoint: '', via_endpoint: '', server_name: '', pinned_spki_sha256: '', origin: 'local' };
}
export function emptyTarget(): TargetForm {
  return { host: '', port: '', weight: '1', dns_policy: '', allow_private_lan: false };
}

export function emptyRouteForm(workspaceId = ''): RouteFormState {
  return {
    workspace_id: workspaceId, ingress_group_id: '', pinned_ingress_node_id: '', external_ref: '',
    remark: '', tags_text: '', sort_order: '0', protocol: 'tcp', matcher_type: 'port', matcher_value: '',
    port_mode: 'auto', listen_port_start: '', listen_port_end: '', port_map_mode: 'one_to_one',
    link_mode: 'direct', direction: 'forward', hops: [], targets: [emptyTarget()],
    dns_policy: 'prefer_v4', listen_ip_override: '', egress_bind_ip_override: '',
    tcp_idle_timeout_secs: '', udp_idle_timeout_secs: '', inbound_proxy_protocol: 'off',
    outbound_proxy_protocol: 'off', trusted_proxies_text: '',
    guard_block_port_25: false, guard_block_ssrf_private: false, guard_src_allow_text: '', guard_src_deny_text: '',
    guard_reject_empty_sni: false, guard_allow_http_websocket: false,
    guard_require_tls: false, guard_block_plain_http: false, guard_peek_timeout_ms: '0',
    guard_max_concurrent_conns: '0', guard_max_concurrent_per_ip: '0', guard_sni_whitelist_text: '', guard_sni_blacklist_text: '',
    guard_block_http_bittorrent: false, default_rate_bps: '0', rate_burst_bytes: '0', rate_max_conns: '0',
    cutoff_mode_override: '', traffic_limit_bytes: '', traffic_reset_cycle: 'none', traffic_alert_pct: '',
    bandwidth_up_bps: '', bandwidth_down_bps: '',
    max_concurrent_conns_override: '', max_concurrent_per_ip_override: '', multiplier_override_text: '',
    expires_at: '',
  };
}

function toLocalInput(iso?: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function lines(values: string[] | undefined): string {
  return (values ?? []).join('\n');
}

/** Project the editable hop fields explicitly. */
export function routeFormFromResponse(r: RouteResponse, editor?: import('../../app/plugins').RouteHopEditor): RouteFormState {
  const base = emptyRouteForm(r.workspace_id);
  const hops: HopForm[] = (r.hops ?? []).map((h) => ({
    ...(editor && { extension: editor.read(h) }),
    node_id: h.node_id ?? '', scheme: h.scheme,
    endpoint: h.endpoint ?? '', via_endpoint: h.via_endpoint ?? '', server_name: h.server_name ?? '',
    pinned_spki_sha256: h.pinned_spki_sha256 ?? '', origin: h.origin ?? 'local',
  }));
  const custom = (r.listen_port_start ?? 0) > 0;
  const num = (v: number | null | undefined) => (v != null ? String(v) : '');
  return {
    ...base, ingress_group_id: r.ingress_group_id ?? '', pinned_ingress_node_id: r.pinned_ingress_node_id ?? '',
    external_ref: r.external_ref ?? '', remark: r.remark ?? '', tags_text: (r.tags ?? []).join(', '),
    sort_order: String(r.sort_order ?? 0), protocol: r.protocol, matcher_type: r.matcher_type,
    matcher_value: r.matcher_value ?? '', port_mode: custom ? 'custom' : 'auto',
    listen_port_start: custom ? String(r.listen_port_start) : '', listen_port_end: custom ? String(r.listen_port_end) : '',
    port_map_mode: r.port_map_mode, direction: r.direction,
    link_mode: hops.length === 0 ? 'direct' : hops.length === 1 ? 'single' : 'multi', hops,
    targets: (r.targets ?? []).map((tg) => ({ host: tg.host, port: String(tg.port), weight: String(tg.weight ?? 1), dns_policy: tg.dns_policy ?? '', allow_private_lan: !!tg.allow_private_lan })),
    dns_policy: r.dns_policy, listen_ip_override: r.listen_ip_override ?? '', egress_bind_ip_override: r.egress_bind_ip_override ?? '',
    tcp_idle_timeout_secs: num(r.tcp_idle_timeout_secs), udp_idle_timeout_secs: num(r.udp_idle_timeout_secs),
    inbound_proxy_protocol: r.inbound_proxy_protocol, outbound_proxy_protocol: r.outbound_proxy_protocol,
    trusted_proxies_text: lines(r.trusted_proxies),
    guard_block_port_25: !!r.guard?.block_port_25, guard_block_ssrf_private: !!r.guard?.block_ssrf_private,
    guard_src_allow_text: lines(r.guard?.src_allow_cidrs), guard_src_deny_text: lines(r.guard?.src_deny_cidrs),
    guard_reject_empty_sni: !!r.guard?.reject_empty_sni, guard_allow_http_websocket: !!r.guard?.allow_http_websocket,
    guard_require_tls: !!r.guard?.require_tls, guard_block_plain_http: !!r.guard?.block_plain_http,
    guard_peek_timeout_ms: String(r.guard?.peek_timeout_ms ?? 0), guard_max_concurrent_conns: String(r.guard?.max_concurrent_conns ?? 0),
    guard_max_concurrent_per_ip: String(r.guard?.max_concurrent_per_ip ?? 0), guard_sni_whitelist_text: lines(r.guard?.sni_whitelist),
    guard_sni_blacklist_text: lines(r.guard?.sni_blacklist), guard_block_http_bittorrent: !!r.guard?.block_http_bittorrent,
    default_rate_bps: String(r.rate_limit?.default_rate_bps ?? 0), rate_burst_bytes: String(r.rate_limit?.burst_bytes ?? 0),
    rate_max_conns: String(r.rate_limit?.max_conns ?? 0),
    cutoff_mode_override: (r.cutoff_mode_override ?? '') as '' | CutoffMode,
    traffic_limit_bytes: num(r.traffic_limit_bytes), traffic_reset_cycle: r.traffic_reset_cycle,
    traffic_alert_pct: num(r.traffic_alert_pct), bandwidth_up_bps: num(r.bandwidth_up_bps),
    bandwidth_down_bps: num(r.bandwidth_down_bps),
    max_concurrent_conns_override: num(r.max_concurrent_conns_override), max_concurrent_per_ip_override: num(r.max_concurrent_per_ip_override),
    multiplier_override_text: r.multiplier_override_bps != null ? multiplierTextFromBps(r.multiplier_override_bps) : '',
    expires_at: toLocalInput(r.expires_at),
  };
}

export * from './billing';
export * from './routePayload';
export * from './routeValidate';
