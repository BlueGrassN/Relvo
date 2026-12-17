/**
 * Import preview and batch commit requests.
 *
 * `POST /api/v1/import/preview {format, content, context}` uses
 * `parse_import` in `crates/relvo-panel-core/src/importer/`. Only the
 * server turns source data into routes. It returns preview rows, the
 * import report and accepted items. The generated API types omit body
 * schemas, so the shared request adapter handles the type cast.
 *
 * Once a preview exists, `routesApi.batchCreateRoutes` submits the
 * accepted items to `POST /api/v1/routes/batch` as a
 * `BatchRoutesRequest {mode, items}`. This uses the same persistence
 * path as the Rust `into_batch_request` helper.
 *
 * The import context includes a workspace ID entered by the user or
 * prefilled from `me.tenant_id`. The ingress group list comes from
 * `GET /api/v1/node-groups` through `listIngressGroups`.
 * Direct templates are scoped to the source selections in docs/import-examples.md.
 *
 * These types mirror `ImportContext`, `ImportReport`, `ImportItemReport`
 * and `ImportWarning` in `importer/mod.rs`. The route client defines the
 * batch types from `dto/route.rs`.
 */

import { ImportSourceError, inspectImportSource } from './importSource';
import { isApiClientError } from '../../api/client';
import { apiRequest } from '../../api/request';
import {
  batchCreateRoutes,
  listGroups,
  type BatchMode,
  type BatchRoutesResponse,
  type NodeGroupResponse,
  type PageResponse,
  type RouteCreateRequest,
} from '../routes/routesApi';
import {
  MAX_IMPORT_ITEMS,
  UNSUPPORTED_FORMAT_CODE,
  errorKeyForCode,
  isDirectTemplate,
  isFormatSupported,
  validateImportFile,
  type ImportFormatId,
  type ImportReport,
  type PreviewRow,
} from './importLogic';

export { listNodes } from '../routes/routesApi';
export type { BatchMode, BatchRoutesResponse, ImportFormatId, RouteCreateRequest };
export type { ImportReport, PreviewRow };

/** Mirror of Rust `ImportContext` (`importer/mod.rs:161-167`); Uuids as strings. */
export interface ImportContextInput {
  workspace_id: string;
  ingress_group_id?: string;
  pinned_ingress_node_id?: string;
  default_protocol: string;
  allow_private_lan: boolean;
}

/** Server preview with per-item results, the report and accepted routes. */
export interface ImportPreviewOutcome {
  format: ImportFormatId;
  rows: PreviewRow[];
  report: ImportReport;
  /** Accepted DTOs, in source order — fed verbatim to batch commit. */
  items: RouteCreateRequest[];
}

/** The UI localizes this error when import preview is unavailable. */
export class ImportUnavailableError extends Error {
  readonly code = 'UNAVAILABLE' as const;
  constructor() {
    super('import preview unavailable: no REST routes landed');
    this.name = 'ImportUnavailableError';
  }
}

export function isImportUnavailableError(error: unknown): error is ImportUnavailableError {
  return error instanceof ImportUnavailableError;
}

/** Unsupported format or structured export. Mirrors Rust `IMPORT_UNSUPPORTED_FORMAT`. */
export class UnsupportedImportFormatError extends Error {
  readonly code = UNSUPPORTED_FORMAT_CODE;
  readonly format: ImportFormatId;
  constructor(format: ImportFormatId) {
    super(`${UNSUPPORTED_FORMAT_CODE}: format ${format} is not supported yet`);
    this.name = 'UnsupportedImportFormatError';
    this.format = format;
  }
}

export function isUnsupportedImportFormatError(error: unknown): error is UnsupportedImportFormatError {
  return error instanceof UnsupportedImportFormatError;
}

class ImportTextEncodingError extends Error {}

// File.text() silently replaces invalid UTF-8. Preserve template bytes, including an optional BOM,
// for the server parser and reject invalid encoding without changing a rule's name or target.
async function templateText(file: File): Promise<string> {
  const bytes = await file.arrayBuffer();
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (cause) {
    throw new ImportTextEncodingError('invalid template encoding', { cause });
  }
}

/* ------------------------------------------------------------------ */
/* Seam methods                                                        */
/* ------------------------------------------------------------------ */

/**
 * Send bytes to the server parser and return the preview outcome.
 * Validates registry support + the 1 MiB mirror cap client-side
 * (server authoritative), reads the file as text, and POSTs
 * `{format, content, context}` to `/api/v1/import/preview`. A
 * server `IMPORT_UNSUPPORTED_FORMAT` reason code maps back to
 * {@link UnsupportedImportFormatError} so the UI copy is stable
 * regardless of which side rejects the format first.
 */
export async function previewImport(
  format: ImportFormatId,
  file: File,
  ctx: ImportContextInput,
): Promise<ImportPreviewOutcome> {
  if (!isFormatSupported(format)) throw new UnsupportedImportFormatError(format);
  const problem = validateImportFile(file.name, file.size, format);
  if (problem === 'tooLarge') {
    throw new Error('import file too large');
  }
  if (problem === 'wrongExtension') throw new Error('import file extension mismatch');
  const content = isDirectTemplate(format) ? await templateText(file) : await file.text();
  const sourceProtocol = inspectImportSource(format, file.name, content);
  try {
    const outcome = await apiRequest<ImportPreviewOutcome>('POST', '/api/v1/import/preview', {
      body: { format, content, context: ctx },
    });
    if (sourceProtocol && (outcome.report.total !== 1 || outcome.items.some((item) => item.protocol !== sourceProtocol))) {
      throw new ImportSourceError('validation.templateMismatch');
    }
    return outcome;
  } catch (error) {
    if (isApiClientError(error) && error.params['reason_code'] === UNSUPPORTED_FORMAT_CODE) {
      throw new UnsupportedImportFormatError(format);
    }
    throw error;
  }
}

/**
 * Commit accepted preview DTOs through the batch endpoint
 * (`POST /api/v1/routes/batch`). Per-item `ApiErrorBody` results are
 * returned verbatim for localized rendering.
 */
export function commitImport(items: RouteCreateRequest[], mode: BatchMode): Promise<BatchRoutesResponse> {
  return batchCreateRoutes({ mode, items });
}

export type IngressGroupQuery = { q: string; page: number };

/** One node-group page. Keep the directory metadata before filtering by role. */
export function listIngressGroups(query?: IngressGroupQuery): Promise<PageResponse<NodeGroupResponse>> {
  return listGroups(query);
}

/** Localize any import error (unavailable/unsupported seam copy; ApiClientError → frozen code). */
export function localizedImportError(
  error: unknown,
  t: (key: string, opts: Record<string, unknown>) => string,
): string {
  if (error instanceof ImportSourceError) return t(error.key, {});
  if (isImportUnavailableError(error)) return t('errors.UNAVAILABLE', {});
  if (error instanceof ImportTextEncodingError) return t('templates.encoding', {});
  if (isUnsupportedImportFormatError(error)) return t('errors.IMPORT_UNSUPPORTED_FORMAT', {});
  if (isApiClientError(error)) {
    const templateError = error.code === 'VALIDATION_FAILED' && isDirectTemplate(error.params.format);
    if (templateError && error.params.reason_code === 'invalid_source_id') return t('templates.invalidId', {});
    const base = templateError
      ? t('templates.fileError', { max: MAX_IMPORT_ITEMS })
      : t(errorKeyForCode(error.code), error.params?.field ? { field: error.params.field } : {});
    return error.requestId ? `${base} (${error.requestId})` : base;
  }
  return t('errors.UNKNOWN_ERROR', {});
}
