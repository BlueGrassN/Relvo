import { formatHostPort } from '../../lib/hostPort';
import type { RouteTransport } from '../../app/plugins';
import { editablePorts, listenerAddress, registration } from './transport';
import { managedEndpoint } from './managed';
import type {
  GroupFormValues,
  NodeFormValues,
} from './schemas';
import { formatPortSpec, parsePortSpec, splitLines } from './portSpec';
import type {
  JsonValue,
  NodeCreateRequest,
  NodeGroupCreateRequest,
  NodeGroupUpdateRequest,
  NodeUpdateRequest,
} from './dto';

/**
 * Pure form→wire builders (unit-tested, no client import).
 *
 * Edits send null for cleared optional fields and [] for empty address lists.
 * - Managed updates only send a changed address. The service owns the
 *   allocated port. Manual edits preserve unknown listener registrations. Adding
 *   a first endpoint to null requires an explicit edit.
 */

function tunnelEndpoint(values: NodeFormValues): JsonValue {
  const { tunnelAddr: addr, tunnelPort: portText } = values;
  if (values.connectionMode === 'direct') return null;
  if (values.connectionMode === 'managed') return { mode: 'auto_tls', addr: addr.trim() };
  if (!addr.trim() && !portText.trim()) return null;
  const listeners = registration(addr.trim(), values.listenerPorts);
  return { addr: addr.trim(), port: Number(portText.trim()), ...(listeners.length ? { tunnel_listens: listeners } : {}) };
}

function canonicalSpec(spec: string): string {
  const parsed = parsePortSpec(spec);
  return parsed.ok ? formatPortSpec(parsed.ranges) : spec.trim();
}

function parseOptionalNat(text: string): JsonValue | undefined {
  const trimmed = text.trim();
  if (trimmed === '') return undefined;
  return JSON.parse(trimmed) as JsonValue;
}

/** True only for the exact editable shape: `{addr: string, port: int}` and nothing else. */
export function isSingleObjectTunnel(value: JsonValue | undefined | null): boolean {
  return !!listenerAddress(value) && Object.keys(value ?? {}).length === 2;
}

interface BaseNodeBody {
  port_pool_spec: string;
  reserved_ports: string;
  listen_ips: JsonValue;
  public_addrs: JsonValue;
  billing_reset_day: number;
  billing_timezone: string;
  node_billing_direction: NodeFormValues['nodeBillingDirection'];
  over_limit_action: NodeFormValues['overLimitAction'];
  nat_port_map?: JsonValue;
  monthly_traffic_limit_bytes?: number;
  provider?: string;
  expires_at?: string;
  max_offline_secs?: number;
  tunnel_endpoint?: JsonValue;
}

function baseNodeBody(values: NodeFormValues): BaseNodeBody {
  const body: BaseNodeBody = {
    port_pool_spec: canonicalSpec(values.portPoolSpec),
    reserved_ports: canonicalSpec(values.reservedPorts),
    listen_ips: splitLines(values.listenIps),
    public_addrs: splitLines(values.publicAddrs),
    billing_reset_day: Number(values.billingResetDay.trim()),
    billing_timezone: values.billingTimezone.trim(),
    node_billing_direction: values.nodeBillingDirection,
    over_limit_action: values.overLimitAction,
  };
  const nat = parseOptionalNat(values.natPortMap);
  if (nat !== undefined) body.nat_port_map = nat;
  if (values.monthlyLimit.trim() !== '') {
    body.monthly_traffic_limit_bytes = Number(values.monthlyLimit.trim());
  }
  if (values.expiresAt.trim() !== '') body.expires_at = new Date(values.expiresAt).toISOString();
  if (values.maxOfflineSecs.trim() !== '') {
    body.max_offline_secs = Number(values.maxOfflineSecs.trim());
  }
  if (values.provider.trim() !== '') body.provider = values.provider.trim();
  return body;
}

export function buildNodeCreate(values: NodeFormValues): NodeCreateRequest {
  return {
    name: values.name.trim(),
    ed25519_pubkey: values.ed25519Pubkey.trim(),
    tunnel_endpoint: tunnelEndpoint(values),
    ...baseNodeBody(values),
  };
}

export function buildNodeUpdate(
  values: NodeFormValues,
  originalTunnel: JsonValue | undefined | null,
  addFirstTunnel = false,
  transports: readonly RouteTransport[] = [],
): NodeUpdateRequest {
  const body: NodeUpdateRequest = {
    name: values.name.trim(),
    ed25519_pubkey: values.ed25519Pubkey.trim(),
    nat_port_map: null,
    monthly_traffic_limit_bytes: null,
    expires_at: null,
    max_offline_secs: null,
    provider: null,
    ...baseNodeBody(values),
  };
  const managed = managedEndpoint(originalTunnel);
  if (values.connectionMode === 'managed') {
    const enable = originalTunnel === null && addFirstTunnel || isSingleObjectTunnel(originalTunnel);
    if ((enable || managed && managed.addr !== values.tunnelAddr.trim()) && values.tunnelAddr.trim()) {
      body.tunnel_endpoint = tunnelEndpoint(values);
    }
    return body;
  }
  if (managed || values.connectionMode === 'direct') return body;
  if (originalTunnel === null && addFirstTunnel && values.tunnelAddr.trim() && values.tunnelPort.trim()) {
    body.tunnel_endpoint = tunnelEndpoint(values);
  }
  const registered = editablePorts(originalTunnel, transports);
  if (isSingleObjectTunnel(originalTunnel) || registered && values.listenerPorts) {
    const obj = originalTunnel as unknown as Record<string, JsonValue>;
    const changed =
      values.tunnelAddr.trim() !== obj['addr'] ||
      Number(values.tunnelPort.trim()) !== obj['port'] ||
      transports.some(({ scheme }) => (registered?.[scheme] ?? '') !== (values.listenerPorts?.[scheme]?.trim() ?? ''));
    if (changed) {
      body.tunnel_endpoint = tunnelEndpoint(values);
    }
  }
  return body;
}

export function buildGroupCreate(values: GroupFormValues): NodeGroupCreateRequest {
  const body: NodeGroupCreateRequest = {
    name: values.name.trim(),
    role: values.role,
    billing_direction: values.billingDirection,
    multiplier_mode: values.multiplierMode,
    multiplier_bps: Number(values.multiplierBps.trim()),
    overhead_factor_bps: Number(values.overheadBps.trim()),
    allow_private_targets: values.allowPrivateTargets,
  };
  const addrs = splitLines(values.publicAddrs);
  if (addrs.length > 0) body.public_addrs = addrs;
  return body;
}

export function buildGroupUpdate(values: GroupFormValues): NodeGroupUpdateRequest {
  // Always send GeoDNS explicitly so clearing the textarea clears
  // the stored addresses (`[]` validates and stores empty).
  return { ...buildGroupCreate(values), public_addrs: splitLines(values.publicAddrs) };
}

/* Value display helpers (pure) */

export function stringArrayValue(value: JsonValue | undefined | null): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

export function summarizeTunnelEndpoint(value: JsonValue | undefined | null): string {
  const endpoint = listenerAddress(value);
  return endpoint ? formatHostPort(endpoint.addr, endpoint.port) : '—';
}

export function tunnelParts(value: JsonValue | undefined): { addr: string; port: string } {
  const endpoint = listenerAddress(value);
  return endpoint ? { addr: endpoint.addr, port: String(endpoint.port) } : { addr: '', port: '' };
}
