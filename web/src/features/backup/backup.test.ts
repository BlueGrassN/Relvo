import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { fetchStub, getBootConfig } = vi.hoisted(() => {
  // openapi-fetch captures fetch when constructing the real apiClient.
  const fetchStub = vi.fn<typeof fetch>();
  vi.stubGlobal('fetch', fetchStub);
  const getBootConfig = () => ({ secretBasePath: 'http://panel.invalid', apiBasePath: '/api/v1' });
  return { fetchStub, getBootConfig };
});
// @ts-expect-error -- Node Vitest has no @ alias; virtual runtime mock, as in scheduleConfig.test.ts.
vi.mock('@/lib/boot', () => ({ getBootConfig }), { virtual: true });
vi.mock('../../lib/boot', () => ({ getBootConfig }));

import {
  BackupPassphraseError,
  exportBackup,
  localizedBackupError,
  stageRestore,
  validateRestore,
  type RestoreDryRunReport,
} from './api';
import { canManageSecurity } from '../auth/access';
import {
  MAX_BUNDLE_BYTES,
  errorKeyForCode,
  fallbackBackupFilename,
  filenameFromContentDisposition,
  isBackupFileTooLarge,
  localizedPassphraseProblem,
  passphraseByteLength,
  sanitizeDownloadFilename,
  validatePassphrase,
} from './backupLogic';

afterAll(() => vi.unstubAllGlobals());

describe('manual passphrases match Rust (12..=1024 UTF-8 bytes)', () => {
  it('counts UTF-8 bytes, not UTF-16 code units', () => {
    expect(passphraseByteLength('abc')).toBe(3);
    expect(passphraseByteLength('é')).toBe(2);
    expect(passphraseByteLength('密')).toBe(3);
    expect(passphraseByteLength('🔐')).toBe(4);
  });

  it.each([
    [0, 'required'],
    [1, 'tooShort'],
    [11, 'tooShort'],
    [12, null],
    [1024, null],
    [1025, 'tooLong'],
  ] as const)('validates %i ASCII bytes', (length, problem) => {
    expect(validatePassphrase('a'.repeat(length))).toBe(problem);
  });

  it('validates the byte boundaries even with multibyte characters', () => {
    expect(validatePassphrase('密密🔐a')).toBe('tooShort'); // 11 bytes
    expect(validatePassphrase('密密🔐ab')).toBeNull(); // 12 bytes
    expect(validatePassphrase('🔐'.repeat(256))).toBeNull(); // 1024 bytes
    expect(validatePassphrase('🔐'.repeat(256) + 'a')).toBe('tooLong'); // 1025 bytes
  });

  it('counts whitespace and combining characters without altering the input', () => {
    expect(validatePassphrase(' '.repeat(11))).toBe('tooShort');
    expect(validatePassphrase(' '.repeat(12))).toBeNull();
    expect(validatePassphrase(' e\u0301密🔐 ')).toBeNull(); // 12 bytes only if left unchanged
  });

  it.each([
    ['required', 'validation.passwordRequired', {}],
    ['tooShort', 'validation.passwordTooShort', { min: 12 }],
    ['tooLong', 'validation.passwordTooLong', { max: 1024 }],
  ] as const)('uses the same localized feedback in the form and adapter for %s', (problem, key, opts) => {
    const translate = vi.fn((key: string) => key);
    expect(localizedPassphraseProblem(problem, translate)).toBe(key);
    expect(localizedBackupError(new BackupPassphraseError(problem), translate)).toBe(key);
    expect(translate.mock.calls).toEqual([[key, opts], [key, opts]]);
  });
});

function mockRestoreFile() {
  const arrayBuffer = vi.fn(async () => Uint8Array.of(1, 2, 3).buffer);
  return { file: { arrayBuffer } as unknown as File, arrayBuffer };
}

describe('manual backup API (mocked fetch, no archive or network)', () => {
  const report: RestoreDryRunReport = {
    manifest: {
      format: 1,
      created_at_unix: 1_800_000_000,
      cluster_epoch: 'fixture-epoch',
      migrations: [],
      db_len: 8192,
      app_version: 'fixture-version',
    },
    ca_verified: true,
    requires_offline_import: false,
  };

  beforeEach(() => {
    fetchStub.mockReset();
  });

  it.each([
    { label: 'empty input', passphrase: '', problem: 'required' },
    { label: '11-byte input', passphrase: '密密🔐a', problem: 'tooShort' },
    { label: '1025-byte input', passphrase: '🔐'.repeat(256) + 'a', problem: 'tooLong' },
  ] as const)('rejects $label before file reads or requests', async ({ passphrase, problem }) => {
    const { file, arrayBuffer } = mockRestoreFile();
    const error = { name: 'BackupPassphraseError', code: 'PASSPHRASE_INVALID', problem };

    await expect(exportBackup(passphrase)).rejects.toMatchObject(error);
    await expect(validateRestore(file, passphrase)).rejects.toMatchObject(error);
    await expect(stageRestore(file, passphrase)).rejects.toMatchObject(error);
    expect(arrayBuffer).not.toHaveBeenCalled();
    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([validateRestore, stageRestore])('does not upload after a session change during %s file read', async (send) => {
    const { file, arrayBuffer } = mockRestoreFile();
    let generation = 1;
    const request = send(file, 'fixture passphrase', () => generation === 1);
    expect(arrayBuffer).toHaveBeenCalledOnce();
    generation++;
    await expect(request).rejects.toMatchObject({ name: 'AbortError' });
    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    ['no restart flag', { validation: report }],
    ['restart false', { restart_required: false, validation: report }],
    ['restart string', { restart_required: 'true', validation: report }],
    ['missing validation', { restart_required: true }],
    ['failed CA verification', { restart_required: true, validation: { ...report, ca_verified: false } }],
    ['offline-only database', { restart_required: true, validation: { ...report, requires_offline_import: true } }],
    ['missing manifest', { restart_required: true, validation: { ca_verified: true } }],
    ['invalid timestamp', {
      restart_required: true,
      validation: { ...report, manifest: { ...report.manifest, created_at_unix: 'unknown' } },
    }],
  ] as const)('does not confirm a 2xx staging response with %s', async (_, data) => {
    fetchStub.mockResolvedValueOnce(Response.json({ data }));
    const request = stageRestore(mockRestoreFile().file, 'fixture passphrase');
    await expect(request).rejects.toMatchObject({ name: 'BackupStageUnconfirmedError' });
    await expect(request.catch((error) => localizedBackupError(error, (key) => key)))
      .resolves.toBe('restore.stageUnconfirmed');
    expect(fetchStub).toHaveBeenCalledOnce();
  });

  it('rejects malformed preflight data before the page can offer staging', async () => {
    fetchStub.mockResolvedValueOnce(Response.json({ data: { ca_verified: true, manifest: null } }));
    await expect(validateRestore(mockRestoreFile().file, 'fixture passphrase')).rejects.toThrow();
    expect(fetchStub).toHaveBeenCalledOnce();
  });

  it('sends the untouched passphrase for export, preflight and staging', async () => {
    const passphrase = ' e\u0301密🔐 ';
    const { file, arrayBuffer } = mockRestoreFile();
    fetchStub
      .mockResolvedValueOnce(new Response('fake bytes'))
      .mockResolvedValueOnce(Response.json({ data: report }))
      .mockResolvedValueOnce(Response.json({ data: { validation: report, restart_required: true } }));

    await exportBackup(passphrase);
    await expect(validateRestore(file, passphrase)).resolves.toEqual(report);
    await expect(stageRestore(file, passphrase)).resolves.toEqual({ validation: report, restartRequired: true });

    expect(arrayBuffer).toHaveBeenCalledTimes(2);
    expect(fetchStub).toHaveBeenCalledTimes(3);
    expect(fetchStub).toHaveBeenNthCalledWith(1, 'http://panel.invalid/api/v1/backup/export', expect.objectContaining({
      method: 'POST',
      body: JSON.stringify({ passphrase }),
    }));
    for (const [index, action] of [[1, 'validate'], [2, 'stage']] as const) {
      const request = fetchStub.mock.calls[index]?.[0] as Request;
      expect(request.url).toBe('http://panel.invalid/api/v1/backup/restore/' + action);
      expect(request.method).toBe('POST');
      expect(await request.json()).toEqual({ passphrase, bundle_base64: 'AQID' });
    }
  });
});

describe('bundle size cap (Rust MAX_BUNDLE_BYTES)', () => {
  it('mirrors plaintext + 49 + metadata + 4', () => {
    expect(MAX_BUNDLE_BYTES).toBe(256 * 1024 * 1024 + 49 + 64 * 1024 + 4);
    expect(isBackupFileTooLarge(MAX_BUNDLE_BYTES)).toBe(false);
    expect(isBackupFileTooLarge(MAX_BUNDLE_BYTES + 1)).toBe(true);
  });
});

describe('download filename helpers', () => {
  it('sanitizes paths and control chars', () => {
    expect(sanitizeDownloadFilename('/etc/passwd')).toBe('passwd');
    expect(sanitizeDownloadFilename('..\\evil\u0001.rvbk')).toBe('evil.rvbk');
    expect(sanitizeDownloadFilename('')).toBe('');
    expect(sanitizeDownloadFilename(null)).toBe('');
  });

  it('falls back to scheduler-style naming', () => {
    const d = new Date(Date.UTC(2026, 0, 2, 3, 4, 5));
    expect(fallbackBackupFilename(d)).toBe('relvo-backup-20260102T030405Z.rvbk');
  });

  it('extracts filename from Content-Disposition', () => {
    expect(filenameFromContentDisposition('attachment; filename="a b.rvbk"')).toBe('a b.rvbk');
    expect(filenameFromContentDisposition('attachment')).toBe('');
    expect(filenameFromContentDisposition(null)).toBe('');
  });
});

describe('role + error mapping', () => {
  it('requires site authority for backup management', () => {
    expect(canManageSecurity({ role: 'super_admin', scopes: [] })).toBe(true);
    expect(canManageSecurity({ role: 'admin', scopes: [] })).toBe(false);
    expect(canManageSecurity({ role: 'user', scopes: ['system.admin'] })).toBe(true);
    expect(canManageSecurity({ role: 'user', scopes: ['users.manage'] })).toBe(false);
    expect(canManageSecurity(undefined)).toBe(false);
  });

  it('maps frozen codes, falls back for unknown', () => {
    expect(errorKeyForCode('FORBIDDEN')).toBe('errors.FORBIDDEN');
    expect(errorKeyForCode('UNAVAILABLE')).toBe('errors.UNAVAILABLE');
    expect(errorKeyForCode('NOPE')).toBe('errors.UNKNOWN_ERROR');
    expect(errorKeyForCode(undefined)).toBe('errors.UNKNOWN_ERROR');
  });
});
