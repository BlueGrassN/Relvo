import type { BackupConfigView, BackupSinkId, SchedulerConfigInput } from './api';
import { rebaseScheduleEdits, type RouteEdits, type ScheduleSecrets } from './scheduleConfig';

export type SchedulerFields = { interval_secs: string; keep_last: string; run_on_start: boolean };
type Section = 'scheduler' | BackupSinkId;
export type Conflict = { section: Section; field: string; remote: string | boolean };
export type ScheduleDraft = {
  scheduler: Partial<SchedulerFields>;
  edits: RouteEdits;
  secrets: ScheduleSecrets;
  conflicts: Conflict[];
};
export const emptySecrets: ScheduleSecrets = { passphrase: '', bot_token: '', secret_access_key: '', password: '' };
export const blankDraft: ScheduleDraft = { scheduler: {}, edits: {}, secrets: emptySecrets, conflicts: [] };

export function displayScheduler(view: BackupConfigView, edits?: Partial<SchedulerFields>): SchedulerFields {
  const { interval_secs, keep_last, run_on_start } = view.scheduler;
  return { interval_secs: String(interval_secs), keep_last: String(keep_last), run_on_start, ...edits };
}

export function schedulerInput(view: BackupConfigView, draft: ScheduleDraft): SchedulerConfigInput {
  const { interval_secs, keep_last, run_on_start } = displayScheduler(view, draft.scheduler);
  return { interval_secs: Number(interval_secs), keep_last: Number(keep_last), run_on_start };
}

// The wire format replaces all scheduler fields and a submitted sink's
// public route. Compare each edited field with both versions before a PUT.
export function rebaseDraft(previous: BackupConfigView, fresh: BackupConfigView, draft: ScheduleDraft) {
  const conflicts: Conflict[] = [];
  function merge<T extends Record<string, string | boolean | undefined>>(section: Section, original: T, latest: T, local?: Partial<T>) {
    const result = { ...local };
    const same = (a: T[keyof T] | undefined, b: T[keyof T] | undefined) =>
      section === 'scheduler' && typeof a === 'string' && typeof b === 'string'
        ? Number(a) === Number(b) : (a ?? '') === (b ?? '');
    for (const field of Object.keys(result) as (keyof T & string)[]) {
      const before = original[field];
      const remote = latest[field];
      const edit = result[field];
      if (same(edit, before) || same(edit, remote)) {
        delete result[field];
      } else if (!same(before, remote) || draft.conflicts.some(c => c.section === section && c.field === field)) {
        conflicts.push({ section, field, remote: remote ?? '' });
      }
    }
    return result;
  }
  const scheduler = merge('scheduler', displayScheduler(previous), displayScheduler(fresh), draft.scheduler);
  const pending = rebaseScheduleEdits(previous, draft.edits);
  const edits = {
    telegram: merge('telegram', previous.telegram.route, fresh.telegram.route, pending.telegram),
    s3: merge('s3', previous.s3.route, fresh.s3.route, pending.s3),
    webdav: merge('webdav', previous.webdav.route, fresh.webdav.route, pending.webdav),
  };
  // A local credential must never silently follow another operator's
  // destination change. Keep unrelated edits and request a fresh review.
  const secrets = { ...draft.secrets };
  const fields = { telegram: 'bot_token', s3: 'secret_access_key', webdav: 'password' } as const;
  let cleared = false;
  for (const sink of Object.keys(fields) as BackupSinkId[]) {
    const key = fields[sink];
    if (secrets[key] && JSON.stringify(previous[sink]) !== JSON.stringify(fresh[sink])) {
      secrets[key] = '';
      cleared = true;
    }
  }
  if (secrets.passphrase && previous.has_backup_passphrase !== fresh.has_backup_passphrase) {
    secrets.passphrase = '';
    cleared = true;
  }
  return { draft: { scheduler, edits, secrets, conflicts }, cleared };
}

export function resolveConflicts(draft: ScheduleDraft, choice: 'server' | 'local'): ScheduleDraft {
  const resolved = { ...draft, conflicts: [] };
  if (choice === 'local') return resolved;
  const scheduler = { ...draft.scheduler };
  const edits = { ...draft.edits };
  for (const { section, field } of draft.conflicts) {
    if (section === 'scheduler') delete scheduler[field as keyof SchedulerFields];
    else {
      const retained = { ...edits[section] };
      Reflect.deleteProperty(retained, field);
      edits[section] = retained;
    }
  }
  return { ...resolved, scheduler, edits };
}
