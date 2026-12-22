import { MAX_IMPORT_ITEMS, type ImportFormatId } from './importLogic';

type Problem = 'templates.backup' | 'templates.wrongText' | 'templates.invalidFlvx'
  | 'templates.invalidAurora' | 'templates.invalidNyanpass' | 'templates.duplicateKey'
  | 'validation.templateMismatch';

/** Report a fixed localization key without any source fields or JSON diagnostics. */
export class ImportSourceError extends Error {
  constructor(readonly key: Problem) {
    super(key);
  }
}

type Check = (value: unknown) => boolean;
const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);
const string = (value: unknown): value is string => typeof value === 'string';
const number: Check = (value) => typeof value === 'number' && Number.isFinite(value);
const flag: Check = (value) => typeof value === 'boolean';
const address: Check = (value) => string(value) && !value.includes('@') && !value.includes('://');
const nullable = (check: Check): Check => (value) => value === null || check(value);
const list = (check: Check): Check => (value) =>
  Array.isArray(value) && value.length <= MAX_IMPORT_ITEMS && value.every(check);

// Allow only named, typed fields before upload, including nested selections.
// The server owns rule validation, placement and route construction.
function shape(required: Record<string, Check>, optional: Record<string, Check> = {}): Check {
  const fields = { ...required, ...optional };
  const names = Object.keys(required);
  return (value) => record(value) && names.every((key) => Object.hasOwn(value, key))
    && Object.keys(value).every((key) => Object.hasOwn(fields, key) && fields[key](value[key]));
}

const accounting = { createdTime: number, updatedTime: number, inx: number };
const chain = shape(
  { id: number, tunnelId: number, nodeId: number, chainType: string },
  { port: number, strategy: string, inx: number, protocol: string },
);
const tunnel = shape(
  { id: number, name: string, type: number, status: number, trafficRatio: number, flow: number, protocol: string },
  { ...accounting, relayAuthMode: string, inIp: address, ipPreference: string, probeTargetHost: address,
    probeTargetPort: number, chainTunnels: list(chain) },
);
const forward = shape(
  { id: number, name: string, tunnelId: number, remoteAddr: address, strategy: string, status: number, proxyProtocol: number },
  { ...accounting, userId: number, userName: string, inFlow: number, outFlow: number,
    forwardPorts: nullable(list(shape({ nodeId: number, port: number }))), speedId: number, ipMaxConn: number,
    ipSpeedId: number, proxyProtocolReceive: number, proxyProtocolSend: number },
);
const flvx = shape({ version: (value) => value === '1.0', exportedAt: number, tunnels: list(tunnel), forwards: list(forward) });

const limit = nullable(number);
const limits = shape({}, {
  egress_limit: limit, ingress_limit: limit, valid_until: limit, due_action: limit, quota: limit, quota_action: limit,
});
const rule = shape({
  id: number, portId: number, isActive: flag, method: (value) => value === 'SOCAT',
  config: shape({ type: string, remote_address: address, remote_port: number }, { remote_ip: nullable(address) }),
});
const aurora = shape({ data: shape({ port: shape({
  id: number, serverId: number, num: number, externalNum: nullable(number), isActive: flag,
  config: limits, forwardRule: rule,
}) }) });
const integer: Check = Number.isSafeInteger;
const nyanpass = shape({ name: string, listen_port: integer, dest: list(address) });
const legacy = shape({ name: string, listen_port: integer, target_host: address, target_port: integer });

// JSON.parse collapses duplicate members. Count source keys outside quoted
// strings so a later duplicate cannot obscure a private nested section.
function sourceKeyCount(text: string): number {
  let count = 0;
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    if (quoted && text[i] === '\\') i++;
    else if (text[i] === '"') quoted = !quoted;
    else if (!quoted && text[i] === ':') count++;
  }
  return count;
}

const privateSections = new Set(['nodes', 'users', 'configs', 'permissions', 'userTunnels',
  'speedLimits', 'userGroups', 'tunnelGroups', 'secret', 'password', 'pwd', 'remoteToken', 'token']);

function inspectJson(text: string, problem: Problem): unknown {
  let count = 0;
  let value: unknown;
  try {
    value = JSON.parse(text, (key, entry: unknown) => {
      if (privateSections.has(key)) throw new ImportSourceError('templates.backup');
      if (record(entry)) count += Object.keys(entry).length;
      return entry;
    });
  } catch (error) {
    throw error instanceof ImportSourceError ? error : new ImportSourceError(problem);
  }
  if (count !== sourceKeyCount(text)) throw new ImportSourceError('templates.duplicateKey');
  return value;
}

type SourceProtocol = 'tcp' | 'udp' | 'tcp_udp';

function auroraProtocol(text: string): SourceProtocol {
  const doc = inspectJson(text, 'templates.invalidAurora');
  if (aurora(doc) && record(doc) && record(doc.data) && record(doc.data.port)) {
    const rule = doc.data.port.forwardRule;
    if (record(rule) && record(rule.config)) {
      if (rule.config.type === 'TCP') return 'tcp';
      if (rule.config.type === 'UDP') return 'udp';
      if (rule.config.type === 'ALL') return 'tcp_udp';
    }
  }
  throw new ImportSourceError('templates.invalidAurora');
}

/** Inspect a local copy. The original decoded text is sent unchanged or the request is stopped. */
export function inspectImportSource(format: ImportFormatId, filename: string, content: string): SourceProtocol | undefined {
  const text = content.replace(/^\uFEFF/, '');
  if (/^[^\S\n\r]*--[^\S\n\r]+PostgreSQL database dump/im.test(text)) throw new ImportSourceError('templates.backup');
  if (format === 'aurora') return auroraProtocol(text);
  if ((format === 'nyanpass_legacy' && filename.toLowerCase().endsWith('.json'))
      || (format === 'nyanpass' && text.trimStart().startsWith('['))) {
    const input = inspectJson(text, 'templates.invalidNyanpass');
    if (!Array.isArray(input) || !input.length || !list(format === 'nyanpass' ? nyanpass : legacy)(input)) {
      throw new ImportSourceError('templates.invalidNyanpass');
    }
    return;
  }
  if (format === 'nyanpass') {
    const lines = text.split(/\r?\n/);
    if (lines.at(-1) === '') lines.pop();
    if (!lines.length || lines.length > MAX_IMPORT_ITEMS
      || !lines.every((line) => nyanpass(inspectJson(line, 'templates.invalidNyanpass')))) {
      throw new ImportSourceError('templates.invalidNyanpass');
    }
    return;
  }
  if (format === 'flux' && filename.toLowerCase().endsWith('.json')) {
    if (!flvx(inspectJson(text, 'templates.invalidFlvx'))) throw new ImportSourceError('templates.invalidFlvx');
    return;
  }
  if (format === 'flux' || format === 'nyanpass_legacy') {
    // Keep bracketed IPv6 targets available. A renamed backup or JSON
    // mixed into a clipboard export must never reach preview.
    const separator = format === 'flux' ? '|' : '#';
    if (!text.includes(separator) || /^[^\S\n\r]*(?:\{|\[[^\S\n\r]*[\[{"\]])/m.test(text)
      || text.split(/\r?\n/).some((line) => !address(line.split(separator, 3)[format === 'flux' ? 0 : 2] ?? ''))) {
      throw new ImportSourceError('templates.wrongText');
    }
    return;
  }
  // Changing the selector or renaming a whole backup must not bypass the
  // local check. Leave native TOML, YAML and CSV syntax to the server.
  if (/^\s*(?:\[\s*)?\{\s*"/.test(text)) {
    const doc = inspectJson(text, 'templates.backup');
    if (record(doc) && ('tunnels' in doc || 'forwards' in doc || 'data' in doc || 'exportedAt' in doc)) {
      throw new ImportSourceError('templates.backup');
    }
  }
}
