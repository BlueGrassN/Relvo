import type { RouteTransport } from '../../app/plugins';
import { formatHostPort } from '../../lib/hostPort';
import { isValidIpv6, normalizeHostname } from '../routes/routeValidate';
import type { JsonValue } from './dto';
import { bareHost, listenerPort, managedEndpoint } from './managed';

const object = (value: JsonValue | undefined): value is Record<string, JsonValue> =>
  !!value && typeof value === 'object' && !Array.isArray(value);

function publishedHost(addr: string) {
  if (!isValidIpv6(addr)) return normalizeHostname(addr);
  try {
    const host = new URL('https://[' + addr + ']').hostname.slice(1, -1);
    const mapped = /^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/.exec(host);
    if (!mapped) return host;
    return mapped.slice(1).flatMap(group => {
      const n = parseInt(group, 16);
      return [n >> 8, n & 255];
    }).join('.');
  } catch {
    return '';
  }
}

function validEntry(entry: JsonValue) {
  return object(entry) && Object.keys(entry).length === 3
    && typeof entry.scheme === 'string' && typeof entry.addr === 'string'
    && entry.addr === entry.addr.trim() && bareHost(entry.addr)
    && listenerPort(entry.port);
}

// A node publishes one base address. Additional transports are separate
// listener registrations and never supply the base listener's host or port.
export function listenerAddress(value: JsonValue | undefined) {
  if (!object(value)) return null;
  if ('mode' in value) return managedEndpoint(value);
  if (typeof value.addr !== 'string' || value.addr !== value.addr.trim() || !bareHost(value.addr)
    || !listenerPort(value.port)) return null;
  if ('tunnel_listens' in value) {
    const list = value.tunnel_listens;
    if (Object.keys(value).length !== 3 || !Array.isArray(list) || list.length > 16) return null;
    const schemes = new Set<string>();
    for (const entry of list) {
      if (!object(entry) || !validEntry(entry) || typeof entry.scheme !== 'string' || schemes.has(entry.scheme)) return null;
      schemes.add(entry.scheme);
    }
  } else if (Object.keys(value).length !== 2) return null;
  return { addr: value.addr, port: value.port };
}

export function registeredAddress(value: JsonValue | undefined, scheme: string) {
  if (!object(value) || 'mode' in value || !Array.isArray(value.tunnel_listens) || !listenerAddress(value)) return '';
  const entry = value.tunnel_listens.find(v => object(v) && v.scheme === scheme);
  if (!object(entry)) return '';
  const host = publishedHost(String(entry.addr));
  return host ? formatHostPort(host, Number(entry.port)) : '';
}

// Only offer edits to the exact single-address shape generated here.
// Unknown providers or extra fields survive unrelated changes by omission.
export function editablePorts(value: JsonValue | undefined, transports: readonly RouteTransport[]) {
  const main = listenerAddress(value);
  if (!main || !object(value) || !Array.isArray(value.tunnel_listens) || !value.tunnel_listens.length) return;
  const ports: Record<string, string> = {};
  for (const entry of value.tunnel_listens) {
    if (!object(entry) || typeof entry.scheme !== 'string'
      || publishedHost(String(entry.addr)) !== publishedHost(main.addr) || entry.scheme in ports
      || !transports.some(t => t.scheme === entry.scheme)) return;
    ports[entry.scheme] = String(entry.port);
  }
  return ports;
}

export function registration(addr: string, ports?: Record<string, string>) {
  return Object.entries(ports ?? {}).filter(([, port]) => port.trim())
    .map(([scheme, port]) => ({ scheme, addr: publishedHost(addr), port: Number(port) }));
}

export function listenerConfig(addr: string, ports?: Record<string, string>) {
  if (!bareHost(addr)) return '';
  const bind = isValidIpv6(publishedHost(addr)) ? '::' : '0.0.0.0';
  return registration(addr, ports)
    .filter(({ port }) => listenerPort(port))
    .map(({ scheme, port }) => ['[[tunnel_listens]]', 'scheme = "' + scheme + '"',
      'listen_addr = "' + formatHostPort(bind, port) + '"'].join('\n')).join('\n\n');
}
