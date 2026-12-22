/**
 * Import limits and helpers mirror the Rust importer.
 * The upload adapter checks source fields before sending a file.
 * Only the server builds routes from an accepted source.
 *
 * Sources:
 * - `crates/relvo-panel-core/src/importer/mod.rs:49-51` — size/item caps.
 * - `crates/relvo-panel-core/src/importer/mod.rs:114-155` — FORMAT_REGISTRY
 *   (single source of truth; `is_supported` at `:88-93`).
 * - `crates/relvo-panel-core/src/importer/mod.rs:361-379` — `detect_format`.
 * - `crates/relvo-panel-core/src/importer/mod.rs:261-291` — warning/report shapes.
 * - `crates/relvo-panel-core/src/error.rs:13-27` — frozen error codes.
 */

import type { ApiErrorBody } from '../../api/client';

/** Hard cap on one imported document (`importer/mod.rs:49`). */
export const MAX_IMPORT_BYTES = 1024 * 1024;
/** Hard cap on items parsed from one document (`importer/mod.rs:51`). */
export const MAX_IMPORT_ITEMS = 2048;
/** Stable code for formats without a shipped parser (`importer/mod.rs:53`). */
export const UNSUPPORTED_FORMAT_CODE = 'IMPORT_UNSUPPORTED_FORMAT';

export type ImportFormatId =
  | 'flux' | 'aurora' | 'nyanpass' | 'nyanpass_legacy'
  | 'gost_v3' | 'realm' | 'generic_json' | 'generic_csv';

export type DirectTemplate = 'flux' | 'nyanpass_legacy' | 'nyanpass' | 'aurora';

export function isDirectTemplate(format: string): format is DirectTemplate {
  return format === 'flux' || format === 'nyanpass_legacy' || format === 'nyanpass' || format === 'aurora';
}

export interface FormatInfoMirror {
  id: ImportFormatId;
  supported: boolean;
}

/** Mirror of Rust FORMAT_REGISTRY. Direct templates require explicit selection. */
export const FORMAT_REGISTRY_MIRROR: readonly FormatInfoMirror[] = [
  { id: 'flux', supported: true },
  { id: 'aurora', supported: true },
  { id: 'nyanpass', supported: true },
  { id: 'nyanpass_legacy', supported: true },
  { id: 'gost_v3', supported: true },
  { id: 'realm', supported: true },
  { id: 'generic_json', supported: true },
  { id: 'generic_csv', supported: true },
];

export function isFormatSupported(id: ImportFormatId): boolean {
  return FORMAT_REGISTRY_MIRROR.some((f) => f.id === id && f.supported);
}

/** Locale key segment per registry id (`sources.*` in import.json). */
const LABEL_KEYS: Record<ImportFormatId, string> = {
  flux: 'flux',
  aurora: 'aurora',
  nyanpass: 'nyanpass',
  nyanpass_legacy: 'nyanpassLegacy',
  gost_v3: 'gostV3',
  realm: 'realm',
  generic_json: 'genericJson',
  generic_csv: 'genericCsv',
};

export function formatLabelKey(id: ImportFormatId): string {
  return `sources.${LABEL_KEYS[id]}`;
}

/** Keep picker hints and pre-read validation in sync. */
const EXTENSIONS: Record<ImportFormatId, readonly string[]> = {
  flux: ['.txt', '.json'],
  aurora: ['.json'],
  nyanpass: ['.jsonl', '.json', '.txt'],
  nyanpass_legacy: ['.txt', '.json'],
  gost_v3: ['.yaml', '.yml'],
  realm: ['.toml'],
  generic_json: ['.json'],
  generic_csv: ['.csv'],
};

export function acceptedExtensions(format: ImportFormatId): string {
  return EXTENSIONS[format].join(',');
}

export type ImportFileProblem = 'tooLarge' | 'wrongExtension' | 'multipleFiles';

export function validateImportFile(
  name: string,
  sizeBytes: number,
  format: ImportFormatId,
): ImportFileProblem | null {
  if (sizeBytes > MAX_IMPORT_BYTES) return 'tooLarge';
  const allowed = EXTENSIONS[format];
  if (allowed) {
    const lower = name.toLowerCase();
    if (!allowed.some((ext) => lower.endsWith(ext))) return 'wrongExtension';
  }
  return null;
}

/**
 * Display-only mirror of Rust `detect_format` (`importer/mod.rs:361-379`).
 * Returns a format *label* for supported formats only; it never builds
 * routes and its result never substitutes for the server parse.
 */
export function detectFormatByContent(text: string): ImportFormatId | null {
  const trimmed = (text.startsWith('\uFEFF') ? text.slice(1) : text).trim();
  if (trimmed.includes('[[endpoints]]')) return 'realm';
  if (trimmed.includes('services:') && trimmed.includes('forwarder')) return 'gost_v3';
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) return 'generic_json';
  const first = trimmed.split(/\r?\n/, 1)[0] ?? '';
  const lower = first.toLowerCase();
  if (lower.includes('listen_port') && lower.includes('target_host')) return 'generic_csv';
  return null;
}

/** Mirror of Rust `ImportWarning` (`importer/mod.rs:261-265`). */
export interface ImportWarning {
  code: string;
  field: string;
  message: string;
}

/** Mirror of Rust `ImportItemReport` (`importer/mod.rs:270-279`). */
export interface ImportItemReport {
  index: number;
  external_ref?: string;
  ok: boolean;
  warnings: ImportWarning[];
  error?: ApiErrorBody | null;
}

/** Mirror of Rust `ImportReport` (`importer/mod.rs:283-291`). */
export interface ImportReport {
  format: ImportFormatId;
  total: number;
  accepted: number;
  rejected: number;
  /** Omitted on the wire when the document has no file-level warnings. */
  warnings?: ImportWarning[];
  items: ImportItemReport[];
}

/**
 * The server combines `ImportItemReport` with display fields from
 * accepted `RouteCreateRequest` items. The preview table can show
 * the route name, listener, protocol and targets without rendering
 * source secrets.
 */
export interface PreviewRow {
  index: number;
  external_ref?: string;
  remark?: string;
  protocol?: string;
  listen?: string;
  limits?: { up?: number; down?: number; traffic?: number; expires?: string };
  targets: string[];
  ok: boolean;
  warnings: ImportWarning[];
  error?: ApiErrorBody | null;
}

export const PREVIEW_ROW_FILTERS = ['all', 'rejected', 'conflicts', 'warnings'] as const;
export type PreviewRowFilter = (typeof PREVIEW_ROW_FILTERS)[number];

export function isPreviewConflict(row: PreviewRow): boolean {
  const reason = row.error?.details?.reason_code;
  return !row.ok && (row.error?.code === 'CONFLICT' || reason === 'reserved_port' || reason === 'outside_port_pool');
}

/** Server and preview indices are zero-based. Only earlier source rows can cause a duplicate. */
export function conflictingRow(row: PreviewRow): number | undefined {
  if (row.error?.code !== 'CONFLICT' || row.error.details?.reason_code !== 'duplicate_item') return;
  const raw = row.error.details.conflict_index;
  if (typeof raw !== 'string' || !/^(0|[1-9]\d*)$/.test(raw)) return;
  const index = Number(raw);
  if (index < row.index && index < MAX_IMPORT_ITEMS) return index + 1;
}

export function uncheckedPlacement(row: PreviewRow): boolean {
  return row.warnings.some((warning) => warning.code === 'placement_unchecked');
}

/** Row filters may overlap; group original rows in source order without renumbering. */
export function groupPreviewRows(
  rows: readonly PreviewRow[],
): Readonly<Record<PreviewRowFilter, readonly PreviewRow[]>> {
  const rejected: PreviewRow[] = [];
  const conflicts: PreviewRow[] = [];
  const warnings: PreviewRow[] = [];
  for (const row of rows) {
    if (!row.ok) rejected.push(row);
    if (isPreviewConflict(row)) conflicts.push(row);
    if (row.warnings.length > 0) warnings.push(row);
  }
  return { all: rows, rejected, conflicts, warnings };
}

export function summarizeRows(rows: readonly PreviewRow[]): { total: number; accepted: number; rejected: number } {
  const accepted = rows.filter((r) => r.ok).length;
  return { total: rows.length, accepted, rejected: rows.length - accepted };
}

/** Only translate known warning codes. Never render a server-supplied warning message. */
const KNOWN_WARNING_CODES: ReadonlySet<string> = new Set([
  'unsupported_field', 'truncated_field', 'placement_unchecked', 'direct_template', 'batch_too_large', 'best_effort_batch_too_large',
]);

export function warningKeyForCode(code: string): string {
  return KNOWN_WARNING_CODES.has(code) ? `warnings.${code}` : 'warnings.fallback';
}

/** Row errors use the existing reason_code parameter on the frozen error envelope. */
export function rowErrorKey(error: ApiErrorBody, directTemplate: boolean): string | null {
  const reason = error.details?.reason_code;
  if (error.code === 'VALIDATION_FAILED' && reason === 'udp_target_requires_ip') return 'templates.udpTarget';
  if (error.code === 'VALIDATION_FAILED' && reason === 'outside_port_pool') return 'templates.outsidePortPool';
  if (error.code === 'VALIDATION_FAILED' && reason === 'reserved_port') return 'templates.reservedPort';
  if (error.code === 'CONFLICT' && reason === 'listen_conflict') return 'templates.listenConflict';
  if (error.code === 'CONFLICT' && reason === 'external_ref_conflict') return 'templates.externalRefConflict';
  if (error.code === 'VALIDATION_FAILED' && error.details?.field === 'expires_at') return 'templates.invalidExpiry';
  if (error.code === 'CONFLICT' && reason === 'duplicate_item') return 'templates.duplicate';
  if (!directTemplate) return null;
  if (error.code !== 'VALIDATION_FAILED') return null;
  switch (reason) {
    case 'invalid_listener': return 'templates.invalidListener';
    case 'unsupported_policy': return 'templates.unsupportedPolicy';
    case 'unsupported_tunnel': return 'templates.unsupportedTunnel';
    case 'unsupported_protocol': return 'templates.unsupportedProtocol';
    case 'multiple_targets': return 'templates.multipleTargets';
    case 'invalid_port': return 'templates.invalidPort';
    case 'invalid_host_port':
    case 'missing_port':
    case 'invalid_target_host': return 'templates.invalidTarget';
    default: return 'templates.invalidRow';
  }
}

/** Frozen error codes (`error.rs:13-27`) plus client-seam codes. */
const KNOWN_ERROR_CODES: ReadonlySet<string> = new Set([
  'UNAUTHORIZED', 'FORBIDDEN', 'NOT_FOUND', 'BAD_REQUEST', 'CONFLICT',
  'RATE_LIMITED', 'LOOP_DETECTED', 'QUOTA_EXCEEDED', 'SSRF_BLOCKED',
  'VALIDATION_FAILED', 'INTERNAL_ERROR',
  'NETWORK_ERROR', 'UNKNOWN_ERROR', 'UNAVAILABLE', UNSUPPORTED_FORMAT_CODE,
]);

export function errorKeyForCode(code: string | undefined): string {
  return code && KNOWN_ERROR_CODES.has(code) ? `errors.${code}` : 'errors.UNKNOWN_ERROR';
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let value = bytes;
  let unit = 'B';
  for (const u of units) {
    value /= 1024;
    unit = u;
    if (value < 1024) break;
  }
  return `${value.toFixed(1)} ${unit}`;
}
