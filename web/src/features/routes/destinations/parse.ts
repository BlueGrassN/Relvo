import { isValidHostname, isValidIpv4, isValidIpv6, normalizeHostname, parseUint } from '../routeValidate';

export type Destination = { host: string; port: string };
export type ParseError = 'invalidHost' | 'invalidPort' | 'invalidLink' | 'unsupported' | 'tooLong' | 'oneLine';
type Result = Destination | { error: ParseError };

const MAX_LINK_CHARS = 8192;
const LINK_SCHEMES = new Set([
  'http', 'https', 'socks', 'socks4', 'socks4a', 'socks5', 'socks5h',
  'vless', 'vmess', 'trojan', 'trojan-go', 'ss', 'ssr', 'tuic', 'hysteria', 'hy', 'hysteria2', 'hy2', 'anytls',
]);

// TargetDto takes an unbracketed IP or a DNS name without a terminal dot.
// Numeric dotted strings must be valid IPv4 even though DNS label syntax permits them.
export function destinationHost(raw: string): string | null {
  const host = raw.trim();
  if (host.includes(':')) {
    const ipv6 = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
    if (/\s/.test(ipv6) || !isValidIpv6(ipv6)) return null;
    // The URL parser rejects malformed embedded IPv4 tails, including leading zeroes.
    if (ipv6.includes('.')) {
      try { new URL('http://[' + ipv6 + ']/'); } catch { return null; }
    }
    return ipv6;
  }
  const name = normalizeHostname(host);
  if (name.endsWith('.') || !isValidHostname(name)) return null;
  if (/^[.\d]+$/.test(name) && (!isValidIpv4(name) || /(?:^|\.)0\d/.test(name))) return null;
  return name;
}

export function destinationPort(raw: string): string | null {
  if (!/^\d{1,5}$/.test(raw)) return null;
  const port = parseUint(raw);
  return port !== null && port >= 1 && port <= 65535 ? String(port) : null;
}

function fields(host: unknown, port: unknown): Result {
  const name = typeof host === 'string' && !/\s/.test(host) && destinationHost(host);
  if (!name) return { error: 'invalidHost' };
  const number = (typeof port === 'number' || typeof port === 'string') && destinationPort(String(port));
  return number ? { host: name, port: number } : { error: 'invalidPort' };
}

function endpoint(text: string): Result {
  // Require brackets for combined IPv6 endpoints. Never guess where a bare IPv6 address ends.
  const pair = /^(\[[^\]]+\]|[^:\[\]]+):([^:]*)$/.exec(text);
  if (!pair) return { error: text.includes(':') ? 'invalidHost' : 'invalidPort' };
  return fields(pair[1], pair[2]);
}

// Both URL-safe unpadded links and standard base64 are in use. The caller
// catches decoding failures and returns a fixed code, never the failing text.
function decode(text: string): string {
  const encoded = decodeURIComponent(text).replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return '';
  return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(encoded), c => c.charCodeAt(0)));
}

function encodedLink(scheme: string, text: string): Result {
  const decoded = decode(text);
  if (!decoded || /[\r\n]/.test(decoded) && scheme !== 'vmess') return { error: 'invalidLink' };
  if (scheme === 'vmess') {
    const config: unknown = JSON.parse(decoded);
    if (!config || typeof config !== 'object' || !('add' in config) || !('port' in config)) {
      return { error: 'invalidLink' };
    }
    return fields(config.add, config.port);
  }
  if (scheme === 'ssr') {
    // SSR places four additional colon-delimited fields after the port.
    const match = /^(.+):(\d+):[^:/?]*:[^:/?]+:[^:/?]*:[^:/?]+$/.exec(decoded.split('/?', 1)[0]);
    return match ? fields(match[1], match[2]) : { error: 'invalidLink' };
  }
  const at = decoded.lastIndexOf('@');
  if (at <= 0 || !decoded.slice(0, at).includes(':')) return { error: 'invalidLink' };
  return endpoint(decoded.slice(at + 1));
}

function link(scheme: string, rest: string): Result {
  if (!LINK_SCHEMES.has(scheme)) return { error: 'unsupported' };
  const address = rest.split(/[?#]/, 1)[0];
  if (scheme === 'ssr' || ((scheme === 'vmess' || scheme === 'ss') && !address.includes('@'))) {
    return encodedLink(scheme, address);
  }
  // Read the authority exactly as pasted. URL.port would erase explicit :80
  // or :443, and URL.hostname may silently reinterpret malformed numeric IPs.
  const authority = address.split('/', 1)[0];
  if (!authority || /[\s\\]/.test(authority)) return { error: 'invalidLink' };
  const at = authority.indexOf('@');
  if (at === 0 || at !== authority.lastIndexOf('@')) return { error: 'invalidLink' };
  if (at < 0 && ['vless', 'vmess', 'ss', 'trojan', 'trojan-go', 'tuic', 'anytls'].includes(scheme)) {
    return { error: 'invalidLink' };
  }
  const server = authority.slice(at + 1);
  if ((scheme === 'http' || scheme === 'https') && (!server.includes(':') || /^\[[^\]]+\]$/.test(server))) {
    return fields(server, scheme === 'https' ? 443 : 80);
  }
  return endpoint(server);
}

/** Pure, bounded projection. No URL, user info, query, label or exception leaves this call. */
export function parseDestination(raw: string, allowHostOnly = false): Result {
  if (raw.length > MAX_LINK_CHARS) return { error: 'tooLong' };
  const text = raw.trim();
  if (/[\r\n]/.test(text)) return { error: 'oneLine' };
  if (!text || /[\p{Cc}\p{Cf}]/u.test(text)) return { error: 'invalidHost' };
  const match = /^([a-z][a-z0-9+.-]*):\/\//i.exec(text);
  if (match) {
    try {
      return link(match[1].toLowerCase(), text.slice(match[0].length));
    } catch {
      return { error: 'invalidLink' };
    }
  }
  const host = destinationHost(text);
  if (host && allowHostOnly) return { host, port: '' };
  if (!host && !text.includes(':')) return { error: 'invalidHost' };
  return endpoint(text);
}
