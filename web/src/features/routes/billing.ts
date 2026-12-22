import type { RoutePathEditor } from '../../app/plugins';
import { formatHostPort } from '../../lib/hostPort';
import { isValidIpv4, isValidIpv6 } from './ipLiteral';
import type { RouteFormState } from './routeForm';
import type { NodeGroupMultiplierMode, NodeGroupResponse, RouteResponse } from './routesApi';

/**
 * Transparent billing math (landed `services/rate_calculator/calc.rs`):
 * `billed = round_half_up(base * M_bps * K_bps / 100_000_000)` in
 * BigInt; override replaces combined group multiplier
 * (`effective_multiplier`); modes ingress_only/sum/product.
 */
export const BPS_DENOMINATOR = 100_000_000n;
export const DEFAULT_OVERHEAD_BPS = 10_000;

export function multiplierBpsFromText(text: string): number | null {
  const s = text.trim();
  if (s === '') return null;
  if (!/^\d+(?:\.\d{1,4})?$/.test(s)) return -1;
  const bps = Math.round(Number(s) * 10_000);
  return Number.isSafeInteger(bps) ? bps : -1;
}
export function multiplierTextFromBps(bps: number): string {
  return String(bps / 10_000);
}
/** Effective M: route override replaces combined group multiplier. */
export function effectiveMultiplierBps(overrideBps: number | null | undefined, combinedBps: number | null): number | null {
  if (overrideBps != null) return overrideBps;
  return combinedBps;
}
export function combineMultiplierBps(mode: NodeGroupMultiplierMode, factors: number[]): number | null {
  if (factors.length === 0 || factors.some((f) => f < 0 || !Number.isSafeInteger(f))) return null;
  if (mode === 'ingress_only') return factors[0] ?? null;
  if (mode === 'sum') return factors.reduce((a, b) => a + b, 0);
  let product = 1n;
  for (const f of factors) product *= BigInt(f);
  const denom = 10_000n ** BigInt(factors.length - 1);
  return Number((product + denom / 2n) / denom);
}
/** `round_half_up(base * M * K / 1e8)` in BigInt; mirrors landed `apply_bps`. */
export function billedBytes(base: number, multiplierBps: number, overheadBps: number): number {
  if (base < 0 || multiplierBps < 0 || overheadBps < 0) return 0;
  const numerator = BigInt(Math.trunc(base)) * BigInt(multiplierBps) * BigInt(overheadBps);
  const billed = (numerator + BPS_DENOMINATOR / 2n) / BPS_DENOMINATOR;
  return Number(billed);
}
export interface GroupMemberLike { group_id: string; node_id: string; weight?: number; priority?: number; is_backup?: boolean }
export interface BillingFactors {
  /** Exact effective M, or null when unresolved (then `estimateBps` may hold an ingress-only estimate). */
  effectiveBps: number | null;
  estimateBps: number | null;
  exact: boolean;
  /** Unresolved leg could make the true combined M zero (product mode / no ingress group) — FREE confirm must arm. */
  mayBeFree: boolean;
  source: 'override' | 'group' | 'estimate' | 'none';
  overheadBps: number;
  unresolvedLegs: number;
}
export interface BillingResolveOptions {
  allGroups?: readonly NodeGroupResponse[];
  members?: readonly GroupMemberLike[];
  pathEditor?: RoutePathEditor;
}
const NIL_NODE = '00000000-0000-0000-0000-000000000000';
/**
 * Mirror landed `helpers.rs` leg derivation: ingress factor first, then
 * per managed hop (nil skipped) the smallest-id eligible group factor
 * (last hop: egress|hybrid; earlier: relay|egress|hybrid).
 */
function resolveLegFactors(form: RouteFormState, ingressGroup: NodeGroupResponse, opts: BillingResolveOptions): { factors: number[]; unresolved: number } {
  const groupsById = new Map((opts.allGroups ?? []).map((g) => [g.id, g]));
  const members = opts.members ?? [];
  const factors = [ingressGroup.multiplier_bps];
  let unresolved = 0;
  const editor = opts.pathEditor;
  const hops = editor && form.hops.some(h => h.scheme === editor.scheme) ? editor.billingHops(form.hops) : form.hops;
  hops.forEach((hop, idx) => {
    if (hop.extension !== undefined) {
      const group = groupsById.get(editor?.hop?.group(hop.extension) ?? '');
      if (group) factors.push(group.multiplier_bps);
      else unresolved += 1;
      return;
    }
    const nodeId = hop.node_id.trim();
    if (!nodeId || nodeId === NIL_NODE) return;
    const isLast = idx + 1 === hops.length;
    const eligible = members
      .filter((m) => m.node_id === nodeId)
      .map((m) => groupsById.get(m.group_id))
      .filter((g): g is NodeGroupResponse => Boolean(g))
      .filter((g) => (isLast ? g.role === 'egress' || g.role === 'hybrid' : g.role === 'relay' || g.role === 'egress' || g.role === 'hybrid'));
    eligible.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const winner = eligible[0];
    if (winner) factors.push(winner.multiplier_bps);
    else unresolved += 1;
  });
  return { factors, unresolved };
}
export function billingFactors(form: RouteFormState, ingressGroup?: NodeGroupResponse | null, opts: BillingResolveOptions = {}): BillingFactors {
  const overheadBps = ingressGroup?.overhead_factor_bps ?? DEFAULT_OVERHEAD_BPS;
  const overrideBps = multiplierBpsFromText(form.multiplier_override_text);
  if (overrideBps != null && overrideBps >= 0) {
    return { effectiveBps: overrideBps, estimateBps: null, exact: true, mayBeFree: false, source: 'override', overheadBps, unresolvedLegs: 0 };
  }
  if (!ingressGroup) {
    const hasManagedHop = form.hops.some((h) => h.extension !== undefined || (h.node_id.trim() && h.node_id.trim() !== NIL_NODE));
    return { effectiveBps: null, estimateBps: null, exact: false, mayBeFree: hasManagedHop, source: 'none', overheadBps, unresolvedLegs: hasManagedHop ? 1 : 0 };
  }
  const { factors, unresolved } = resolveLegFactors(form, ingressGroup, opts);
  if (unresolved === 0) {
    const combined = combineMultiplierBps(ingressGroup.multiplier_mode, factors);
    return { effectiveBps: combined, estimateBps: null, exact: combined != null, mayBeFree: combined === 0, source: 'group', overheadBps, unresolvedLegs: 0 };
  }
  // Unresolved legs: ingress_only ignores trailing factors (exact); sum/product => ingress-only ESTIMATE (B2).
  if (ingressGroup.multiplier_mode === 'ingress_only') {
    return { effectiveBps: ingressGroup.multiplier_bps, estimateBps: null, exact: true, mayBeFree: ingressGroup.multiplier_bps === 0, source: 'group', overheadBps, unresolvedLegs: unresolved };
  }
  const estimate = combineMultiplierBps(ingressGroup.multiplier_mode, [ingressGroup.multiplier_bps]);
  // R2: arm FREE confirm for product (any unresolved leg may zero it) OR when the estimate itself is 0 (sum + ingress 0).
  const mayBeFree = ingressGroup.multiplier_mode === 'product' || estimate === 0;
  return { effectiveBps: null, estimateBps: estimate, exact: false, mayBeFree, source: 'estimate', overheadBps, unresolvedLegs: unresolved };
}
export function isFreeMultiplier(effectiveBps: number | null): boolean { return effectiveBps === 0; }

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'] as const;
export function formatBytes(bytes: number, locale: string): string {
  if (!Number.isFinite(bytes) || bytes < 0) return `0 B`;
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) { value /= 1024; unit += 1; }
  const formatted = new Intl.NumberFormat(locale, { maximumFractionDigits: unit === 0 ? 0 : 2 }).format(value);
  return `${formatted} ${BYTE_UNITS[unit]}`;
}
export function formatMultiplier(bps: number | null, locale: string): string {
  if (bps == null) return '—';
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 4 }).format(bps / 10_000)}×`;
}

/* ---------------- address helpers ---------------- */

export function firstPublicAddr(value: unknown): string | null {
  if (!Array.isArray(value) || !value.every(item => typeof item === 'string')) return null;
  return value.find(item => item.trim())?.trim() ?? null;
}
export function listenPorts(rule: Pick<RouteResponse, 'listen_port_start' | 'listen_port_end'>): string {
  const { listen_port_start: start, listen_port_end: end } = rule;
  return end > start ? start + '-' + end : String(start);
}
export { formatHostPort };
function stripHostRoutePrefix(addr: string): string {
  const slash = addr.indexOf('/');
  if (slash < 0) return addr;
  const prefix = addr.slice(slash + 1);
  if (prefix !== '32' && prefix !== '128') return addr;
  const host = addr.slice(0, slash);
  if (/\s/.test(host)) return addr;
  // The form predicates are more permissive; require unpadded decimal octets at the tail.
  if (host.includes('.')) {
    const tail = host.slice(host.lastIndexOf(':') + 1);
    if (!tail.includes('.') || /(^|\.)0\d/.test(tail)) return addr;
  }
  const isHost = prefix === '32' ? isValidIpv4(host) : isValidIpv6(host);
  return isHost ? host : addr;
}

type PublicAddressNode = { id: string; public_addrs?: unknown };

/** GeoDNS group address wins, then only the explicitly pinned node. */
function routePublicHost(route: RouteResponse, groups: readonly NodeGroupResponse[], nodes: PublicAddressNode[]): string | null {
  const group = route.ingress_group_id ? groups.find((g) => g.id === route.ingress_group_id) : undefined;
  const groupAddr = firstPublicAddr(route.ingress_public_addrs) || firstPublicAddr(group?.public_addrs);
  if (groupAddr) return groupAddr;
  // N1: only the PINNED node may supply an address — never an arbitrary first node.
  const node = route.pinned_ingress_node_id ? nodes.find((n) => n.id === route.pinned_ingress_node_id) : undefined;
  return firstPublicAddr(node?.public_addrs);
}

function formatRouteAddress(host: string | null, port: number): string | null {
  if (host) return formatHostPort(host, port);
  return port > 0 ? `:${port}` : null;
}

/** Display/copy a host route as host:port without its single-address mask. */
export function routeDisplayAddress(route: RouteResponse, groups: readonly NodeGroupResponse[], nodes: PublicAddressNode[]): string | null {
  const host = routePublicHost(route, groups, nodes);
  const address = formatRouteAddress(host === null ? null : stripHostRoutePrefix(host), route.listen_port_start);
  return address && route.listen_port_end > route.listen_port_start ? address + '-' + route.listen_port_end : address;
}

/** Use the display endpoint for the address column of the portal's local port table. */
export function routePortTableAddress(route: RouteResponse, groups: readonly NodeGroupResponse[], nodes: PublicAddressNode[]): string | null {
  return routeDisplayAddress(route, groups, nodes);
}
