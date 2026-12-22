import { z } from 'zod';
import type { BackupConfigInput, BackupSinkId, SchedulerConfigInput } from './api';
import { localizedPassphraseProblem, validatePassphrase, type PassphraseProblem } from './backupLogic';

// SchedulerInput and the bounds enforced by routes/backup/store.rs::save_config.
const INTERVAL_RANGE = { min: 60, max: 604_800 } as const;
const KEEP_LAST_RANGE = { min: 1, max: 100 } as const;

export type ScheduleSaveProblem =
  | { field: 'interval_secs' }
  | { field: 'keep_last' }
  | { field: 'passphrase'; problem: PassphraseProblem };

function inIntegerRange(value: number, { min, max }: { min: number; max: number }): boolean {
  return Number.isInteger(value) && value >= min && value <= max;
}

/** Only omitted, null, or exactly empty scheduled passphrases keep the stored value.
 * Nonempty input uses the same raw UTF-8 limits as manual backup.
 */
export function validateScheduleSave({ scheduler, passphrase }: {
  scheduler: SchedulerConfigInput;
  passphrase?: string | null;
}): ScheduleSaveProblem | null {
  if (!inIntegerRange(scheduler.interval_secs, INTERVAL_RANGE)) return { field: 'interval_secs' };
  if (!inIntegerRange(scheduler.keep_last, KEEP_LAST_RANGE)) return { field: 'keep_last' };
  if (passphrase == null || passphrase === '') return null;
  const problem = validatePassphrase(passphrase);
  return problem ? { field: 'passphrase', problem } : null;
}

export function localizedScheduleSaveProblem(
  problem: ScheduleSaveProblem, t: (key: string, opts: Record<string, unknown>) => string,
): string {
  switch (problem.field) {
    case 'interval_secs': return t('validation.intervalInvalid', { ...INTERVAL_RANGE });
    case 'keep_last': return t('validation.keepLastInvalid', { ...KEEP_LAST_RANGE });
    case 'passphrase': return localizedPassphraseProblem(problem.problem, t);
  }
}

/** Only select editable public routing and secret presence from the Rust redacted view.
 * Extra fields (including credentials) must never enter form state or a PUT.
 * Unedited timeouts are deliberately omitted: the server preserves them.
 */
function splitRoute<T extends { configured: boolean }>({ configured, ...route }: T) {
  return { configured, route };
}
const flags = { configured: z.boolean(), enabled: z.boolean() };
const optionalText = z.string().optional();
const SINKS = ['telegram', 's3', 'webdav'] as const;
const recipients = z.array(z.enum(SINKS)).max(SINKS.length);
const lastRun = z.object({
  finished_at_unix: z.number().int().positive().max(253402300799),
  outcome: z.enum(['completed', 'config_failed', 'export_failed', 'delivery_failed']),
  pushed: recipients,
  failed_sinks: recipients,
}).refine(({ outcome, pushed, failed_sinks }) => {
  const targets = [...pushed, ...failed_sinks];
  if (new Set(targets).size !== targets.length) return false;
  if (outcome === 'delivery_failed') return failed_sinks.length > 0;
  return outcome === 'completed' ? !failed_sinks.length : !targets.length;
});

export const backupConfigView = z.object({
  // Presentation only. A malformed result must never disable schedule repair.
  last_run: lastRun.optional().catch(undefined),
  has_backup_passphrase: z.boolean(),
  scheduler: z.object({
    interval_secs: z.number().int().min(INTERVAL_RANGE.min).max(INTERVAL_RANGE.max),
    run_on_start: z.boolean(),
    keep_last: z.number().int().min(KEEP_LAST_RANGE.min).max(KEEP_LAST_RANGE.max),
  }),
  telegram: z.object({
    ...flags, chat_id: z.string().default(''), api_base: optionalText,
  }).transform(splitRoute),
  s3: z.object({
    ...flags, endpoint: z.string().default(''), bucket: z.string().default(''),
    access_key_id: z.string().default(''), prefix: optionalText, region: optionalText, path_style: z.boolean(),
  }).transform(splitRoute),
  webdav: z.object({
    ...flags, base_url: z.string().default(''), username: z.string().default(''), allow_http: z.boolean(),
  }).transform(splitRoute),
});
export type BackupConfigView = z.infer<typeof backupConfigView>;
export type RouteEdits = { [K in BackupSinkId]?: Partial<BackupConfigView[K]['route']> };

function changed<T extends object>(route: T, edits?: Partial<T>): boolean {
  return edits !== undefined && (Object.keys(edits) as (keyof T)[]).some(key => edits[key] !== route[key]);
}

/** An absent sink is a no-op; a present sink replaces its public routing.
 * Never substitute empty/default sections for sinks the operator didn't edit.
 */
export function buildScheduleSave(
  view: BackupConfigView, scheduler: SchedulerConfigInput, edits: RouteEdits,
  secrets: { passphrase: string; bot_token: string; secret_access_key: string; password: string },
): BackupConfigInput {
  const input: BackupConfigInput = { scheduler };
  if (secrets.passphrase) input.passphrase = secrets.passphrase;
  if (changed(view.telegram.route, edits.telegram) || secrets.bot_token) {
    input.telegram = { ...view.telegram.route, ...edits.telegram };
    if (secrets.bot_token) input.telegram.bot_token = secrets.bot_token;
  }
  if (changed(view.s3.route, edits.s3) || secrets.secret_access_key) {
    input.s3 = { ...view.s3.route, ...edits.s3 };
    if (secrets.secret_access_key) input.s3.secret_access_key = secrets.secret_access_key;
  }
  if (changed(view.webdav.route, edits.webdav) || secrets.password) {
    input.webdav = { ...view.webdav.route, ...edits.webdav };
    if (secrets.password) input.webdav.password = secrets.password;
  }
  return input;
}

export type ScheduleSecrets = { passphrase: string; bot_token: string; secret_access_key: string; password: string };

const hasText = (value: string) => /[^\p{White_Space}]/u.test(value); // Rust str::trim whitespace.

function publicTargetPresent(view: BackupConfigView, sink: BackupSinkId): boolean {
  if (sink === 'telegram') return hasText(view.telegram.route.chat_id);
  if (sink === 's3') {
    const { endpoint, bucket, access_key_id } = view.s3.route;
    return [endpoint, bucket, access_key_id].every(hasText);
  }
  const { base_url, username } = view.webdav.route;
  return [base_url, username].every(hasText);
}

function sentSinkSecret(input: BackupConfigInput | undefined, sink: BackupSinkId): boolean {
  if (sink === 'telegram') return hasText(input?.telegram?.bot_token ?? '');
  return !!(sink === 's3' ? input?.s3?.secret_access_key : input?.webdav?.password);
}

export function confirmedScheduleSinks(view: BackupConfigView, input?: BackupConfigInput): ReadonlySet<BackupSinkId> {
  if (input?.passphrase && !view.has_backup_passphrase) {
    return new Set<BackupSinkId>();
  }
  // The shared presence is known. Missing public fields or a write-only
  // presence contradiction can now retire only the corresponding destination.
  return new Set(SINKS.filter((sink) => {
    const { configured, route } = view[sink];
    return configured ? !route.enabled || publicTargetPresent(view, sink) : !sentSinkSecret(input, sink);
  }));
}

export function unalteredScheduleSinks(confirmed: ReadonlySet<BackupSinkId>, input: BackupConfigInput): ReadonlySet<BackupSinkId> {
  // A failed response cannot tell us which submitted values persisted.
  return new Set([...confirmed].filter((sink) => !input.passphrase && input[sink] === undefined));
}

function pendingFields<T extends object>(route: T, edits?: Partial<T>): Partial<T> | undefined {
  if (!edits) return undefined;
  const pending = { ...edits };
  for (const key of Object.keys(pending) as (keyof T)[]) {
    if (pending[key] === route[key]) delete pending[key];
  }
  return pending;
}

/** A fresh read replaces the base. Keep real edits, not fields already reverted to the previous display. */
export function rebaseScheduleEdits(previous: BackupConfigView, edits: RouteEdits): RouteEdits {
  return {
    telegram: pendingFields(previous.telegram.route, edits.telegram),
    s3: pendingFields(previous.s3.route, edits.s3),
    webdav: pendingFields(previous.webdav.route, edits.webdav),
  };
}

function displayedRouteChanged<T extends object>(route: T, edits?: Partial<T>): boolean {
  return edits !== undefined && (Object.keys(edits) as (keyof T)[]).some(key => (edits[key] ?? '') !== (route[key] ?? ''));
}

type PushProblem = 'pushDirty' | 'pushUnverified' | 'pushInactive';

export function schedulePushProblem(
  view: BackupConfigView, confirmed: ReadonlySet<BackupSinkId>, edits: RouteEdits, secrets: ScheduleSecrets, sink: BackupSinkId,
): PushProblem | null {
  const dirty = sink === 'telegram'
    ? hasText(secrets.bot_token) || displayedRouteChanged(view.telegram.route, edits.telegram)
    : sink === 's3'
      ? secrets.secret_access_key !== '' || displayedRouteChanged(view.s3.route, edits.s3)
      : secrets.password !== '' || displayedRouteChanged(view.webdav.route, edits.webdav);
  if (secrets.passphrase !== '' || dirty) return 'pushDirty';
  if (!confirmed.has(sink)) return 'pushUnverified';
  return view.has_backup_passphrase && view[sink].configured && view[sink].route.enabled && publicTargetPresent(view, sink)
    ? null : 'pushInactive';
}
