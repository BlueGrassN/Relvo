/**
 * Typed backup requests for the panel.
 *
 * The server requires security-admin access for every backup route.
 * These include `GET|PUT /api/v1/backup/config` (redacted view,
 * write-only secrets), `POST /api/v1/backup/export {passphrase}`
 * → octet-stream bundle download, `POST /api/v1/backup/restore/
 * validate|stage {passphrase, bundle_base64}` (the file is read
 * and base64-encoded here; staging activates only on panel
 * restart via the boot-time pending-restore hook), and
 * `POST /api/v1/backup/push {sink}`. The generated types include
 * the paths but omit body schemas, so these calls use the shared
 * request adapter. Export uses raw `fetch` because it returns a binary
 * download instead of an envelope.
 *
 * Type mirrors: `BackupManifest`/`ValidateReport` (`backup/mod.rs:69-90`),
 * `SchedulerConfig` (`backup/scheduler.rs:25-38`), pusher configs
 * (`backup/tg.rs:27-33`, `s3.rs:24-34`, `webdav.rs:16-23`). Secret
 * fields are write-only inputs: the view type carries presence
 * booleans only, never secret values.
 */

import { z } from 'zod';
import { isApiClientError, readCsrfToken, toApiClientError } from '../../api/client';
import { apiRequest } from '../../api/request';
import { getBootConfig } from '../../lib/boot';
import {
  errorKeyForCode,
  fallbackBackupFilename,
  filenameFromContentDisposition,
  localizedPassphraseProblem,
  validatePassphrase,
  type PassphraseProblem,
} from './backupLogic';

import {
  backupConfigView,
  localizedScheduleSaveProblem,
  validateScheduleSave,
  type BackupConfigView,
  type ScheduleSaveProblem,
} from './scheduleConfig';

export type { PassphraseProblem, BackupConfigView };

const manifestText = z.string().refine((value) => value.trim() !== '');
const backupManifest = z.object({
  format: z.number().int().nonnegative().max(0xffff_ffff),
  created_at_unix: z.number().int(),
  cluster_epoch: manifestText,
  system_meta_epoch: z.string().nullish(),
  migrations: z.array(z.string()),
  db_len: z.number().int().nonnegative(),
  app_version: manifestText,
});
const dryRunResponse = z.object({
  ca_verified: z.boolean(),
  requires_offline_import: z.boolean(),
  manifest: backupManifest,
});
const stageResponse = z.object({
  restart_required: z.literal(true),
  validation: dryRunResponse.extend({ ca_verified: z.literal(true), requires_offline_import: z.literal(false) }),
});

export type BackupManifest = z.infer<typeof backupManifest>;
export type RestoreDryRunReport = z.infer<typeof dryRunResponse>;

/** Confirms a specific request. The server does not report current marker status. */
export interface RestoreStageReport {
  validation: z.infer<typeof stageResponse>['validation'];
  restartRequired: true;
}

export interface ExportBackupResult {
  blob: Blob;
  filename: string;
}

/** Scheduler/pusher sink ids (scheduler report strings, `scheduler.rs:111-128`). */
export type BackupSinkId = 'telegram' | 's3' | 'webdav';

/** Mirrors Rust `SchedulerConfig` with intervals in whole seconds. */
export interface SchedulerConfigInput {
  interval_secs: number;
  run_on_start: boolean;
  keep_last: number;
}

/** Sink secrets are write-only. The client omits empty inputs to retain stored values. */
export interface TelegramConfigInput {
  enabled: boolean;
  chat_id: string;
  bot_token?: string;
  api_base?: string;
  /** Rust `TgConfig.timeout_secs` (`tg.rs:31`); absent = server default (120). */
  timeout_secs?: number;
}
export interface S3ConfigInput {
  enabled: boolean;
  endpoint: string;
  bucket: string;
  prefix?: string;
  region?: string;
  access_key_id: string;
  secret_access_key?: string;
  path_style?: boolean;
  /** Rust `S3Config.timeout_secs` (`s3.rs:32`); absent = server default (120). */
  timeout_secs?: number;
}
export interface WebdavConfigInput {
  enabled: boolean;
  base_url: string;
  username: string;
  password?: string;
  allow_http?: boolean;
  /** Rust `WebdavConfig.timeout_secs` (`webdav.rs:21`); absent = server default (120). */
  timeout_secs?: number;
}

export interface BackupConfigInput {
  scheduler: SchedulerConfigInput;
  /** Write-only scheduled-backup / push-now passphrase; absent or exactly empty = keep stored. Never read back. */
  passphrase?: string;
  telegram?: TelegramConfigInput;
  s3?: S3ConfigInput;
  webdav?: WebdavConfigInput;
}

/** Read view: secret *presence* only — never values. */
export interface BackupSinkView {
  configured: boolean;
}
export interface PushNowResult {
  sink: BackupSinkId;
  pushed: boolean;
}

/** Client-side passphrase validation error (adapter validates before hitting the seam). */
export class BackupPassphraseError extends Error {
  readonly code = 'PASSPHRASE_INVALID' as const;
  readonly problem: PassphraseProblem;
  constructor(problem: PassphraseProblem) {
    super(`backup passphrase invalid: ${problem}`);
    this.name = 'BackupPassphraseError';
    this.problem = problem;
  }
}

/** Client-side schedule validation error; never includes the supplied value. */
export class BackupScheduleValidationError extends Error {
  readonly problem: ScheduleSaveProblem;
  constructor(problem: ScheduleSaveProblem) {
    super(`backup schedule config invalid: ${problem.field}`);
    this.name = 'BackupScheduleValidationError';
    this.problem = problem;
  }
}

function assertPassphrase(passphrase: string): void {
  const problem = validatePassphrase(passphrase);
  if (problem) throw new BackupPassphraseError(problem);
}

/* ------------------------------------------------------------------ */
/* Wire calls                                                           */
/* ------------------------------------------------------------------ */

/** Chunked base64 of file bytes (restore upload encoding). */
async function fileToBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let text = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    text += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(text);
}

function apiUrl(path: string): string {
  const { secretBasePath, apiBasePath } = getBootConfig();
  const prefix = apiBasePath === '/' ? '' : apiBasePath;
  return `${secretBasePath}${prefix}${path}`;
}

/** Export encrypted backup bytes for download (`BackupService::export_bytes`). */
export async function exportBackup(passphrase: string): Promise<ExportBackupResult> {
  assertPassphrase(passphrase);
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  const csrf = readCsrfToken();
  if (csrf) headers['x-csrf-token'] = csrf;
  let response: Response;
  try {
    response = await fetch(apiUrl('/backup/export'), {
      method: 'POST',
      credentials: 'include',
      headers,
      body: JSON.stringify({ passphrase }),
    });
  } catch (cause) {
    throw new Error('backup export request failed', { cause });
  }
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => undefined);
    throw toApiClientError(body, response);
  }
  const blob = await response.blob();
  const filename =
    filenameFromContentDisposition(response.headers.get('content-disposition')) ||
    fallbackBackupFilename(new Date());
  return { blob, filename };
}

async function requestRestore(
  path: '/api/v1/backup/restore/validate' | '/api/v1/backup/restore/stage',
  file: File,
  passphrase: string,
  isCurrent?: () => boolean,
) {
  assertPassphrase(passphrase);
  const bundle_base64 = await fileToBase64(file);
  // The account can change while the browser reads a large archive.
  if (isCurrent && !isCurrent()) throw new DOMException('Backup form closed', 'AbortError');
  return apiRequest('POST', path, { body: { passphrase, bundle_base64 } });
}

/** Dry-run restore: decrypt + verify, mutates nothing (`validate_restore`). */
export async function validateRestore(
  file: File, passphrase: string, isCurrent?: () => boolean,
): Promise<RestoreDryRunReport> {
  const response = await requestRestore('/api/v1/backup/restore/validate', file, passphrase, isCurrent);
  return dryRunResponse.parse(response);
}

class BackupStageUnconfirmedError extends Error {
  constructor() {
    super('backup staging receipt was not confirmed');
    this.name = 'BackupStageUnconfirmedError';
  }
}

/** Stage a verified restore for boot-time activation (`stage_restore`). */
export async function stageRestore(
  file: File, passphrase: string, isCurrent?: () => boolean,
): Promise<RestoreStageReport> {
  const response = await requestRestore('/api/v1/backup/restore/stage', file, passphrase, isCurrent);
  const receipt = stageResponse.safeParse(response);
  if (!receipt.success) throw new BackupStageUnconfirmedError();
  return { validation: receipt.data.validation, restartRequired: receipt.data.restart_required };
}

/** Load scheduler + sink presence view (never secrets). */
export async function getBackupConfig(): Promise<BackupConfigView> {
  return backupConfigView.parse(await apiRequest('GET', '/api/v1/backup/config'));
}

/** Persist scheduler + sink config; secrets are write-only. */
export async function saveBackupConfig(input: BackupConfigInput): Promise<BackupConfigView> {
  const problem = validateScheduleSave(input);
  if (problem) throw new BackupScheduleValidationError(problem);
  return backupConfigView.parse(await apiRequest('PUT', '/api/v1/backup/config', { body: input }));
}

/** Push one backup to one sink now. */
export async function pushNow(sink: BackupSinkId): Promise<PushNowResult> {
  return apiRequest('POST', '/api/v1/backup/push', { body: { sink } });
}

/* ------------------------------------------------------------------ */
/* Download helper (DOM)                                               */
/* ------------------------------------------------------------------ */

/**
 * Trigger a browser download for an exported blob. The object URL is
 * created, clicked, and revoked in `finally`; it is never stored in
 * state, cache, or storage.
 */
export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

/** Localize backup validation and API errors. */
export function localizedBackupError(
  error: unknown,
  t: (key: string, opts: Record<string, unknown>) => string,
): string {
  if (error instanceof BackupStageUnconfirmedError) return t('restore.stageUnconfirmed', {});
  if (error instanceof BackupPassphraseError) return localizedPassphraseProblem(error.problem, t);
  if (error instanceof BackupScheduleValidationError) return localizedScheduleSaveProblem(error.problem, t);
  if (isApiClientError(error)) {
    const base = t(errorKeyForCode(error.code), error.params?.field ? { field: error.params.field } : {});
    return error.requestId ? `${base} (${error.requestId})` : base;
  }
  return t('errors.UNKNOWN_ERROR', {});
}
