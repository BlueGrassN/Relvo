import { describe, expect, it } from 'vitest';
import { backupConfigView, buildScheduleSave } from './scheduleConfig';
import { blankDraft, rebaseDraft, resolveConflicts, schedulerInput } from './scheduleDraft';

const original = backupConfigView.parse({
  scheduler: { interval_secs: 600, keep_last: 3, run_on_start: false },
  has_backup_passphrase: false,
  telegram: { enabled: false, configured: false, chat_id: 'one' },
  s3: { enabled: false, configured: false, path_style: false },
  webdav: { enabled: false, configured: false, allow_http: false },
});
const remote = {
  ...original,
  scheduler: { interval_secs: 7200, keep_last: 8, run_on_start: true },
  telegram: { configured: true, route: { enabled: true, chat_id: 'two', api_base: 'https://example.test' } },
};

describe('refresh and pre-save schedule reconciliation', () => {
  it('refreshes clean and reverted fields when only a destination changes locally', () => {
    const { draft } = rebaseDraft(original, remote, {
      ...blankDraft, scheduler: { interval_secs: '0600', run_on_start: false },
      edits: { webdav: { username: 'new' }, telegram: { chat_id: 'one' } },
    });
    const input = buildScheduleSave(remote, schedulerInput(remote, draft), draft.edits, draft.secrets);
    expect(input.scheduler).toEqual(remote.scheduler);
    expect(input.telegram).toBeUndefined();
    expect(input.webdav?.username).toBe('new');
    expect(draft.conflicts).toEqual([]);
  });

  it('preserves numeric, unfinished and boolean edits, dropping converged fields', () => {
    const fresh = { ...remote, scheduler: { ...original.scheduler, keep_last: 8 } };
    const { draft } = rebaseDraft(original, fresh, {
      ...blankDraft, scheduler: { interval_secs: '', keep_last: '08', run_on_start: true },
    });
    expect(draft.scheduler).toEqual({ interval_secs: '', run_on_start: true });
    expect(draft.conflicts).toEqual([]);
  });

  it('keeps conflicts visible after repeated reads until explicitly resolved', () => {
    const first = rebaseDraft(original, remote, {
      ...blankDraft, scheduler: { interval_secs: '3600' },
      edits: { telegram: { chat_id: 'three' }, webdav: { username: 'other' } },
    });
    const { draft } = rebaseDraft(remote, remote, first.draft);
    expect(draft.conflicts.map(c => c.field)).toEqual(['interval_secs', 'chat_id']);
    const local = resolveConflicts(draft, 'local');
    expect(rebaseDraft(remote, remote, local).draft.conflicts).toEqual([]);
    expect(schedulerInput(remote, local)).toEqual({ ...remote.scheduler, interval_secs: 3600 });
    const input = buildScheduleSave(remote, schedulerInput(remote, local), local.edits, local.secrets);
    expect(input.telegram).toEqual({ ...remote.telegram.route, chat_id: 'three' });
    const server = resolveConflicts(draft, 'server');
    expect(server.edits.webdav?.username).toBe('other');
    expect(server.edits.telegram?.chat_id).toBeUndefined();
    expect(schedulerInput(remote, server)).toEqual(remote.scheduler);
  });

  it('never carries write-only material to a changed destination', () => {
    const pending = { ...blankDraft, secrets: { ...blankDraft.secrets,
      bot_token: 'fixture', passphrase: 'fixture', password: 'other-fixture' } };
    const result = rebaseDraft(original, { ...remote, has_backup_passphrase: true }, pending);
    expect(result.cleared).toBe(true);
    expect(result.draft.secrets.bot_token).toBe('');
    expect(result.draft.secrets.passphrase).toBe('');
    expect(result.draft.secrets.password).toBe('other-fixture');
    expect(pending.secrets.bot_token).toBe('fixture');
  });
});
