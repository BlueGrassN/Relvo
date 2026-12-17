/**
 * Pure backup limits/helpers mirrored from landed Rust sources.
 * No DOM, no network — unit-tested under node vitest.
 *
 * Sources:
 * - `crates/relvo-panel-core/src/backup/mod.rs:46-50` — bundle caps.
 * - `crates/relvo-panel-core/src/backup/mod.rs:271-279` — passphrase 12..=1024 bytes.
 * - `crates/relvo-panel-core/src/backup/scheduler.rs:103-106` — file naming.
 * - `crates/relvo-panel-core/src/error.rs:13-27` — frozen error codes.
 */

/** Plaintext cap handed to RVBK1 (`backup/mod.rs:46`). */
export const MAX_BACKUP_PLAINTEXT_BYTES = 64 * 1024 * 1024;
/** Outer cleartext-metadata cap (`backup/mod.rs:48`). */
export const MAX_METADATA_BYTES = 64 * 1024;
/** Largest accepted backup file (`backup/mod.rs:50`): plaintext + 49 B overhead + metadata + 4 B. */
export const MAX_BUNDLE_BYTES = MAX_BACKUP_PLAINTEXT_BYTES + 49 + MAX_METADATA_BYTES + 4;
/** Passphrase byte-length bounds (`backup/mod.rs:271-279`), measured in UTF-8 bytes. */
export const MIN_PASSPHRASE_BYTES = 12;
export const MAX_PASSPHRASE_BYTES = 1024;
/** Backup file extension (scheduler naming, `scheduler.rs:103-106`). */
export const BACKUP_EXTENSION = '.rvbk';
/** `SchedulerConfig::default()` seed (`scheduler.rs:30-38`) — draft defaults only, not persisted state. */
export const SCHEDULER_DEFAULTS = { intervalSecs: 3600, runOnStart: true, keepLast: 7 } as const;

const encoder = new TextEncoder();

/** UTF-8 byte length — the Rust `validate_passphrase` measures bytes, not chars. */
export function passphraseByteLength(passphrase: string): number {
  return encoder.encode(passphrase).length;
}

export type PassphraseProblem = 'required' | 'tooShort' | 'tooLong';

/** Validate the original input without trimming or normalizing it. */
export function validatePassphrase(passphrase: string): PassphraseProblem | null {
  if (passphrase === '') return 'required';
  const len = passphraseByteLength(passphrase);
  if (len < MIN_PASSPHRASE_BYTES) return 'tooShort';
  if (len > MAX_PASSPHRASE_BYTES) return 'tooLong';
  return null;
}

export function localizedPassphraseProblem(
  problem: PassphraseProblem,
  t: (key: string, opts: Record<string, unknown>) => string,
): string {
  switch (problem) {
    case 'required':
      return t('validation.passwordRequired', {});
    case 'tooShort':
      return t('validation.passwordTooShort', { min: MIN_PASSPHRASE_BYTES });
    case 'tooLong':
      return t('validation.passwordTooLong', { max: MAX_PASSPHRASE_BYTES });
  }
}

export function isBackupFileTooLarge(sizeBytes: number): boolean {
  return sizeBytes > MAX_BUNDLE_BYTES;
}

/** Strip any path/control chars from a server-suggested download name. */
export function sanitizeDownloadFilename(name: string | null | undefined): string {
  if (!name) return '';
  const base = name.split(/[\\/]/).pop() ?? '';
  return base.replace(/[\u0000-\u001f\u007f]/g, '').trim();
}

/** `relvo-backup-<YYYYMMDDTHHMMSSZ>.rvbk` (scheduler stamp shape, suffix omitted). */
export function fallbackBackupFilename(now: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const stamp =
    `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}` +
    `T${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}Z`;
  return `relvo-backup-${stamp}${BACKUP_EXTENSION}`;
}

/** Extract `filename=` from a Content-Disposition header, if present. */
export function filenameFromContentDisposition(header: string | null | undefined): string {
  if (!header) return '';
  const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(header);
  return match ? sanitizeDownloadFilename(decodeURIComponent(match[1] ?? '')) : '';
}

/** Frozen error codes (`error.rs:13-27`) plus client-side codes. */
const KNOWN_ERROR_CODES: ReadonlySet<string> = new Set([
  'UNAUTHORIZED', 'FORBIDDEN', 'NOT_FOUND', 'BAD_REQUEST', 'CONFLICT',
  'RATE_LIMITED', 'LOOP_DETECTED', 'QUOTA_EXCEEDED', 'SSRF_BLOCKED',
  'VALIDATION_FAILED', 'PRO_FEATURE_REQUIRED', 'INTERNAL_ERROR',
  'NETWORK_ERROR', 'UNKNOWN_ERROR', 'UNAVAILABLE',
]);

export function errorKeyForCode(code: string | undefined): string {
  return code && KNOWN_ERROR_CODES.has(code) ? `errors.${code}` : 'errors.UNKNOWN_ERROR';
}

/** Human byte size for hints (binary units, one decimal above KiB). */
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
