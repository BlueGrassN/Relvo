import { ChevronRight } from 'lucide-react';
import { formatHostPort } from '../../lib/hostPort';

/**
 * Display fields from `RouteResponse` in `crates/relvo-panel-core/src/dto/route.rs`
 * and `HopDto` / `TargetDto` in `route_parts.rs`. Route pages pass server
 * DTOs directly. Missing optional fields yield fewer capsules. Secret-bearing hop
 * fields (`tunnel_credential`, `proof`) are never accepted or shown.
 */
export interface HopLike {
  hop_index?: number | null;
  node_id?: string | null;
  endpoint?: string | null;
  server_name?: string | null;
  scheme?: string | null;
}

export interface TargetLike {
  host?: string | null;
  port?: number | null;
  weight?: number | null;
}

export interface HopChainItem {
  kind: 'hop' | 'target';
  key: string;
  primary: string;
  secondary?: string;
}

function hopLabel(hop: HopLike): string {
  const endpoint = hop.endpoint?.trim();
  if (endpoint) return endpoint;
  const serverName = hop.server_name?.trim();
  if (serverName) return serverName;
  const nodeId = hop.node_id?.trim();
  if (nodeId) return nodeId.length > 8 ? nodeId.slice(0, 8) : nodeId;
  return '';
}

function hopSecondary(hop: HopLike): string | undefined {
  return hop.scheme?.trim() || undefined;
}

function targetLabel(target: TargetLike): string {
  const host = target.host?.trim();
  if (!host) return '';
  return target.port !== null && target.port !== undefined ? formatHostPort(host, target.port) : host;
}

/**
 * Flatten hops + targets into display capsules: hops ordered by
 * `hop_index` when present, then targets in given order. Blank
 * entries are dropped. Pure and unit-tested.
 */
export function buildHopChainItems(
  hops: readonly HopLike[] | null | undefined,
  targets: readonly TargetLike[] | null | undefined,
): HopChainItem[] {
  const items: HopChainItem[] = [];
  const orderedHops = [...(hops ?? [])].sort((a, b) => (a.hop_index ?? 0) - (b.hop_index ?? 0));
  orderedHops.forEach((hop, index) => {
    const primary = hopLabel(hop);
    if (!primary) return;
    items.push({
      kind: 'hop',
      key: `hop-${hop.hop_index ?? index}-${primary}`,
      primary,
      secondary: hopSecondary(hop),
    });
  });
  (targets ?? []).forEach((target, index) => {
    const primary = targetLabel(target);
    if (!primary) return;
    items.push({ kind: 'target', key: `target-${index}-${primary}`, primary });
  });
  return items;
}

export interface HopChainBadgeProps {
  hops?: readonly HopLike[] | null;
  targets?: readonly TargetLike[] | null;
  className?: string;
}

/**
 * Show ingress, hops and targets in order. The container label uses
 * the capsule text. Separators are decorative.
 */
export function HopChainBadge({ hops, targets, className }: HopChainBadgeProps) {
  const items = buildHopChainItems(hops, targets);
  if (items.length === 0) return null;
  return (
    <span
      className={`inline-flex flex-wrap items-center gap-1 ${className ?? ''}`}
      aria-label={items.map((item) => item.primary).join(' → ')}
      role="list"
    >
      {items.map((item, index) => (
        <span key={item.key} role="listitem" className="inline-flex items-center gap-1">
          {index > 0 ? (
            <ChevronRight aria-hidden className="h-3.5 w-3.5 text-muted-foreground" />
          ) : null}
          <span
            className={`rv-badge border ${
              item.kind === 'hop'
                ? 'border-primary/20 bg-primary/5 text-foreground'
                : 'border-accent/20 bg-accent/5 text-foreground'
            }`}
          >
            <span className="max-w-40 truncate">{item.primary}</span>
            {item.secondary ? <span className="text-muted-foreground">{item.secondary}</span> : null}
          </span>
        </span>
      ))}
    </span>
  );
}
