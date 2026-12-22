import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

const fetchStub = vi.hoisted(() => {
  const stub = vi.fn<typeof fetch>();
  // openapi-fetch captures the transport when the real apiClient is constructed.
  vi.stubGlobal('fetch', stub);
  return stub;
});
// @ts-expect-error -- node vitest has no @ alias; virtual runtime mock, as in authApi.test.ts.
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: 'http://panel.invalid' }) }), { virtual: true });

import {
  BackupScheduleValidationError,
  getBackupConfig,
  localizedBackupError,
  saveBackupConfig,
  type BackupConfigInput,
} from './api';
import { buildScheduleSave, localizedScheduleSaveProblem, validateScheduleSave } from './scheduleConfig';

const baseline = {
  has_backup_passphrase: true,
  scheduler: { interval_secs: 7200, run_on_start: true, keep_last: 9 },
  telegram: { configured: true, enabled: true, chat_id: 'local-test', api_base: 'https://tg.invalid', timeout_secs: 57 },
  s3: {
    configured: true, enabled: true, endpoint: 'https://s3.invalid', bucket: 'backups', prefix: 'nightly/',
    region: 'test-region', access_key_id: 'test-id', path_style: true, timeout_secs: 83,
  },
  webdav: {
    configured: true, enabled: true, base_url: 'http://wd.invalid/files', username: 'test-user', allow_http: true, timeout_secs: 61,
  },
};
const empty = { passphrase: '', bot_token: '', secret_access_key: '', password: '' };
let served: unknown;
let puts: unknown[];

beforeEach(() => {
  served = structuredClone(baseline);
  puts = [];
  fetchStub.mockReset().mockImplementation(async input => {
    const req = input as Request;
    expect(req.url).toBe('http://panel.invalid/api/v1/backup/config');
    if (req.method === 'PUT') puts.push(await req.json());
    else expect(req.method).toBe('GET');
    return Response.json({ data: served });
  });
});
afterAll(() => vi.unstubAllGlobals());

describe('schedule editor / real config wire adapter (only fetch is stubbed)', () => {
  it('loads all three active routes, then sends only scheduler when changing retention', async () => {
    const view = await getBackupConfig();
    expect(view.telegram.route).toMatchObject({ enabled: true, chat_id: 'local-test', api_base: 'https://tg.invalid' });
    expect(view.s3.route).toMatchObject({ enabled: true, path_style: true, bucket: 'backups', region: 'test-region' });
    expect(view.webdav.route).toMatchObject({ enabled: true, allow_http: true, username: 'test-user' });
    const scheduler = { ...view.scheduler, keep_last: 20 };
    // The server can even have re-routed a sink after our GET.
    served = { ...baseline, scheduler, s3: { ...baseline.s3, bucket: 'concurrent' } };
    const saved = await saveBackupConfig(buildScheduleSave(view, scheduler, {}, empty));
    expect(puts).toEqual([{ scheduler }]); // no fields to overwrite routing, enable flags, timeouts or sealed secrets
    expect(saved.s3.route.bucket).toBe('concurrent');
    expect(saved.scheduler.keep_last).toBe(20);
  });

  it('allows explicitly disabling only S3 without discarding its routing or echoing read-only fields', async () => {
    const view = await getBackupConfig();
    await saveBackupConfig(buildScheduleSave(view, view.scheduler, { s3: { enabled: false } }, empty));
    expect(puts).toEqual([{ scheduler: view.scheduler, s3: {
      enabled: false, endpoint: 'https://s3.invalid', bucket: 'backups', prefix: 'nightly/',
      region: 'test-region', access_key_id: 'test-id', path_style: true,
    } }]);
  });

  it('does not treat secret presence as enabled or clear credentials when changing a route', async () => {
    served = { ...baseline, webdav: { ...baseline.webdav, enabled: false } };
    const view = await getBackupConfig();
    expect(view.webdav.configured).toBe(true);
    expect(view.webdav.route.enabled).toBe(false);
    await saveBackupConfig(buildScheduleSave(view, view.scheduler, { webdav: { username: 'new-user' } }, empty));
    expect(puts).toEqual([{ scheduler: view.scheduler, webdav: {
      enabled: false, base_url: 'http://wd.invalid/files', username: 'new-user', allow_http: true,
    } }]);
  });

  it('omits reverted edits, and only sends credentials explicitly entered by the operator', async () => {
    served = { ...baseline, telegram: { ...baseline.telegram, bot_token: 'unexpected-wire-field' }, passphrase: 'unexpected-wire-field' };
    const view = await getBackupConfig();
    expect(JSON.stringify(view)).not.toContain('unexpected-wire-field');
    await saveBackupConfig(buildScheduleSave(view, view.scheduler, { webdav: { allow_http: true }, s3: { prefix: 'nightly/' } },
      { ...empty, passphrase: 'local-test-phrase', bot_token: 'replacement-for-test' }));
    expect(puts).toEqual([{ scheduler: view.scheduler, passphrase: 'local-test-phrase', telegram: {
      enabled: true, chat_id: 'local-test', api_base: 'https://tg.invalid', bot_token: 'replacement-for-test',
    } }]);
  });

  it('refuses an incomplete GET instead of inventing disabled sinks', async () => {
    served = { ...baseline, s3: { configured: true } };
    await expect(getBackupConfig()).rejects.toThrow();
    expect(puts).toEqual([]);
  });

  it('accepts an unconfigured server row without requiring optional public strings', async () => {
    served = {
      has_backup_passphrase: false, scheduler: baseline.scheduler, telegram: { configured: false, enabled: false },
      s3: { configured: false, enabled: false, path_style: false }, webdav: { configured: false, enabled: false, allow_http: false },
    };
    const view = await getBackupConfig();
    await saveBackupConfig(buildScheduleSave(view, view.scheduler, {
      telegram: { enabled: true, chat_id: 'new-chat' },
    }, { ...empty, bot_token: 'test-only' }));
    expect(puts).toEqual([{ scheduler: baseline.scheduler, telegram: { enabled: true, chat_id: 'new-chat', bot_token: 'test-only' } }]);
  });
});

describe('schedule save validation', () => {
  it.each([
    { interval_secs: 60, run_on_start: false, keep_last: 1 },
    { interval_secs: 604_800, run_on_start: true, keep_last: 100 },
  ])('accepts $interval_secs seconds and $keep_last copies at the inclusive bounds', async (scheduler) => {
    served = { ...baseline, scheduler };
    expect(validateScheduleSave({ scheduler })).toBeNull();
    await expect(saveBackupConfig({ scheduler })).resolves.toMatchObject({ scheduler });
    expect(puts).toEqual([{ scheduler }]);
  });

  it.each([
    [' 60 ', ' 1 '],
    ['60.0', '1.0'],
    ['6e1', '1e0'],
    ['0x3c', '0x1'],
  ])('accepts valid form values after Number() converts %s and %s', (interval, keepLast) => {
    const scheduler = { interval_secs: Number(interval), run_on_start: true, keep_last: Number(keepLast) };
    expect(validateScheduleSave({ scheduler })).toBeNull();
  });

  it.each([
    ['interval_secs', 59],
    ['interval_secs', 604_801],
    ['interval_secs', 60.5],
    ['interval_secs', NaN],
    ['interval_secs', Infinity],
    ['keep_last', 0],
    ['keep_last', 101],
    ['keep_last', 1.5],
    ['keep_last', NaN],
    ['keep_last', Infinity],
  ] as const)('rejects invalid %s (%s) without sending a request', async (field, value) => {
    const input = { scheduler: { ...baseline.scheduler, [field]: value } };
    const problem = { field };
    expect(validateScheduleSave(input)).toEqual(problem);
    await expect(saveBackupConfig(input)).rejects.toMatchObject({ name: 'BackupScheduleValidationError', problem });
    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    { has_backup_passphrase: undefined },
    { scheduler: { ...baseline.scheduler, interval_secs: 59 } },
    { scheduler: { ...baseline.scheduler, keep_last: 101 } },
  ])('rejects incomplete or invalid schedule responses (%o)', async fields => {
    served = { ...baseline, ...fields };
    await expect(getBackupConfig()).rejects.toThrow();
    expect(puts).toEqual([]);
  });

  it.each([
    { label: 'an 11-byte multibyte passphrase', passphrase: '密密🔐a', reason: 'tooShort' },
    { label: '11 spaces', passphrase: ' '.repeat(11), reason: 'tooShort' },
    { label: 'a 1025-byte passphrase', passphrase: '🔐'.repeat(256) + 'a', reason: 'tooLong' },
  ] as const)('rejects $label before sending any request', async ({ passphrase, reason }) => {
    const input = { scheduler: baseline.scheduler, passphrase };
    const problem = { field: 'passphrase', problem: reason };
    expect(validateScheduleSave(input)).toEqual(problem);
    await expect(saveBackupConfig(input)).rejects.toMatchObject({ name: 'BackupScheduleValidationError', problem });
    expect(fetchStub).not.toHaveBeenCalled();
  });

  it.each([
    { label: '12 bytes with spaces and a combining mark', passphrase: ' e\u0301密🔐 ' },
    { label: '12 spaces', passphrase: ' '.repeat(12) },
    { label: '1024 UTF-8 bytes', passphrase: '🔐'.repeat(256) },
  ])('sends $label without trimming or normalizing', async ({ passphrase }) => {
    const view = await getBackupConfig();
    const input = buildScheduleSave(view, view.scheduler, {}, { ...empty, passphrase });
    expect(validateScheduleSave(input)).toBeNull();
    await saveBackupConfig(input);
    expect(puts).toEqual([{ scheduler: view.scheduler, passphrase }]);
  });

  it('omits an empty editor passphrase and preserves explicit empty or null wire values', async () => {
    const view = await getBackupConfig();
    const { scheduler } = view;
    const omitted = buildScheduleSave(view, scheduler, {}, empty);
    const blank = { scheduler, passphrase: '' };
    const nullable = { scheduler, passphrase: null };
    expect(omitted).toEqual({ scheduler });
    for (const input of [omitted, blank, nullable]) expect(validateScheduleSave(input)).toBeNull();
    await saveBackupConfig(omitted);
    await saveBackupConfig(blank);
    // A wire-level null was always accepted by Rust; leave the public TS input type unchanged.
    await saveBackupConfig(nullable as unknown as BackupConfigInput);
    expect(puts).toEqual([{ scheduler }, blank, nullable]);
  });

  it('keeps destination credential and routing values outside the schedule validator', async () => {
    const view = await getBackupConfig();
    const input = buildScheduleSave(view, view.scheduler, { s3: { prefix: '' } }, {
      ...empty, bot_token: ' ', secret_access_key: 'x', password: '\t',
    });
    await saveBackupConfig(input);
    expect(puts).toEqual([{
      scheduler: view.scheduler,
      telegram: { ...view.telegram.route, bot_token: ' ' },
      s3: { ...view.s3.route, prefix: '', secret_access_key: 'x' },
      webdav: { ...view.webdav.route, password: '\t' },
    }]);
  });

  it.each([
    [{ field: 'interval_secs' }, 'validation.intervalInvalid', { min: 60, max: 604_800 }],
    [{ field: 'keep_last' }, 'validation.keepLastInvalid', { min: 1, max: 100 }],
    [{ field: 'passphrase', problem: 'tooShort' }, 'validation.passwordTooShort', { min: 12 }],
    [{ field: 'passphrase', problem: 'tooLong' }, 'validation.passwordTooLong', { max: 1024 }],
  ] as const)('uses the same localized feedback in the editor and adapter for %j', (problem, key, opts) => {
    const translate = vi.fn((key: string) => key);
    expect(localizedScheduleSaveProblem(problem, translate)).toBe(key);
    expect(localizedBackupError(new BackupScheduleValidationError(problem), translate)).toBe(key);
    expect(translate.mock.calls).toEqual([[key, opts], [key, opts]]);
  });

  it('preserves server-side errors for valid requests', async () => {
    fetchStub.mockResolvedValueOnce(Response.json({
      code: 'FORBIDDEN', message: 'fixture denial', request_id: 'fixture-request',
    }, { status: 403 }));
    await expect(saveBackupConfig({ scheduler: baseline.scheduler })).rejects.toMatchObject({
      code: 'FORBIDDEN', status: 403, requestId: 'fixture-request',
    });
    expect(fetchStub).toHaveBeenCalledTimes(1);
  });
});


it('keeps redacted delivery status out of the save payload', async () => {
  const last = { finished_at_unix: 1700000000, outcome: 'delivery_failed', pushed: ['telegram'], failed_sinks: ['s3', 'webdav'] };
  served = { ...baseline, last_run: { ...last, error: 'private-error', url: 'private-endpoint' } };
  const view = await getBackupConfig();
  expect(view.last_run).toEqual(last);
  await saveBackupConfig(buildScheduleSave(view, view.scheduler, {}, empty));
  expect(puts).toEqual([{ scheduler: baseline.scheduler }]);
  for (const change of [{ failed_sinks: ['private-endpoint'] }, { failed_sinks: ['telegram'] },
    { failed_sinks: [] }, { outcome: 'completed' }, { finished_at_unix: 1e15 }]) {
    served = { ...baseline, last_run: { ...last, ...change } };
    expect((await getBackupConfig()).last_run).toBeUndefined();
  }
});
