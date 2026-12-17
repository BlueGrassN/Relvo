import { formatHostPort } from '../../lib/hostPort';
import { isValidHost, isValidIpv6 } from '../routes/routeValidate';
import type { JsonValue } from './dto';

export type ConnectionMode = 'managed' | 'manual' | 'direct';
export type ManagedEndpoint = { mode: 'auto_tls'; addr: string; port: number };

// The service validates special-use addresses. This checks unambiguous input
// syntax without resolving DNS or deriving a client address from a private link.
export function bareHost(value: string): boolean {
  const host = value.trim();
  return !host.startsWith('[') && isValidHost(host) && !/(?:^|\.)localhost\.?$/i.test(host);
}

export function listenerPort(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535 && value !== 25;
}

export function managedRequest(value: JsonValue | undefined) {
  return value && typeof value === 'object' && !Array.isArray(value) && value.mode === 'auto_tls';
}

export function managedEndpoint(value: JsonValue | undefined): ManagedEndpoint | null {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !managedRequest(value)
    || Object.keys(value).length !== 3 || typeof value.addr !== 'string' || value.addr !== value.addr.trim() || !bareHost(value.addr)
    || typeof value.port !== 'number' || !Number.isInteger(value.port) || value.port < 1024 || value.port > 65535) return null;
  return { mode: 'auto_tls', addr: value.addr, port: value.port };
}

/** Agents bind the wildcard for the address family, even behind a published DNS name. */
export function managedListener(endpoint: ManagedEndpoint) {
  return formatHostPort(isValidIpv6(endpoint.addr) ? '::' : '0.0.0.0', endpoint.port);
}

export function listenerSnippet(endpoint: ManagedEndpoint) {
  return ['[[tunnel_listens]]', 'scheme = "tls"', 'listen_addr = "' + managedListener(endpoint) + '"'].join('\n');
}
