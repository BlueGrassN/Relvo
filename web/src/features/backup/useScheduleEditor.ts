import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  blankDraft, emptySecrets, rebaseDraft, resolveConflicts, schedulerInput,
  type ScheduleDraft, type SchedulerFields,
} from './scheduleDraft';
import {
  getBackupConfig,
  localizedBackupError,
  pushNow,
  saveBackupConfig,
  type BackupConfigInput,
  type BackupConfigView,
  type BackupSinkId,
} from './api';
import {
  buildScheduleSave,
  confirmedScheduleSinks,
  localizedScheduleSaveProblem,
  schedulePushProblem,
  unalteredScheduleSinks,
  validateScheduleSave,
  type RouteEdits,
  type ScheduleSecrets,
} from './scheduleConfig';

export function useScheduleEditor(initial: BackupConfigView, isCurrent: () => boolean) {
  const { t } = useTranslation('backup');
  const [saved, setSaved] = useState(() => ({ view: initial, confirmed: confirmedScheduleSinks(initial) }));
  const [draft, setDraft] = useState<ScheduleDraft>(blankDraft);
  // The live copies close the gap between an input event and the next render.
  const savedRef = useRef(saved);
  const draftRef = useRef(draft);
  const updateSaved = (next: typeof saved) => { savedRef.current = next; setSaved(next); };
  const updateDraft = (next: typeof draft) => { draftRef.current = next; setDraft(next); };
  const { view, confirmed } = saved;
  const { edits, secrets } = draft;
  const tg = { ...view.telegram.route, ...edits.telegram };
  const s3 = { ...view.s3.route, ...edits.s3 };
  const wd = { ...view.webdav.route, ...edits.webdav };
  const edit = <K extends BackupSinkId,>(sink: K, patch: NonNullable<RouteEdits[K]>) => {
    const prev = draftRef.current;
    updateDraft({ ...prev, edits: { ...prev.edits, [sink]: { ...prev.edits[sink], ...patch } } });
  };
  const setSecret = (field: keyof ScheduleSecrets, value: string) => {
    const prev = draftRef.current;
    updateDraft({ ...prev, secrets: { ...prev.secrets, [field]: value } });
  };
  const [busy, setBusy] = useState(false);
  const [pushingSink, setPushingSink] = useState<BackupSinkId | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const updating = useRef(false);
  const pushing = useRef<BackupSinkId | null>(null);
  const configBusy = (active: boolean) => {
    updating.current = active;
    if (isCurrent()) setBusy(active);
  };
  const editScheduler = (patch: Partial<SchedulerFields>) => {
    const prev = draftRef.current;
    updateDraft({ ...prev, scheduler: { ...prev.scheduler, ...patch } });
  };
  const resolve = (choice: 'server' | 'local') => {
    if (!isCurrent() || updating.current) return;
    updateDraft(resolveConflicts(draftRef.current, choice));
    setNotice(t('schedule.resolved'));
  };
  const acceptView = (fresh: BackupConfigView, input?: BackupConfigInput) => {
    const confirmed = confirmedScheduleSinks(fresh, input);
    const pending = draftRef.current;
    const result = rebaseDraft(savedRef.current.view, fresh, input ? { ...pending, secrets: emptySecrets } : pending);
    updateDraft(result.draft);
    updateSaved({ view: fresh, confirmed });
    if (result.cleared) setError(t('schedule.reviewSecrets'));
    return { ...result, confirmed };
  };

  const save = async () => {
    if (!isCurrent() || updating.current || draftRef.current.conflicts.length || pushing.current !== null) return;
    setError(null);
    setNotice(null);
    const valid = (view: BackupConfigView, draft: ScheduleDraft) => {
      const scheduler = schedulerInput(view, draft);
      const problem = validateScheduleSave({ scheduler, passphrase: draft.secrets.passphrase });
      if (problem) setError(localizedScheduleSaveProblem(problem, t));
      return !problem;
    };
    if (!valid(savedRef.current.view, draftRef.current)) return;
    configBusy(true);
    let sent = false;
    try {
      // The API replaces the scheduler and has no revision condition. Read
      // again before sending and stop if a local edit would overwrite a change.
      const fresh = await getBackupConfig();
      if (!isCurrent()) return;
      const merged = acceptView(fresh);
      if (merged.cleared || merged.draft.conflicts.length || !valid(fresh, merged.draft)) return;
      const scheduler = schedulerInput(fresh, merged.draft);
      const input = buildScheduleSave(fresh, scheduler, merged.draft.edits, merged.draft.secrets);
      updateSaved({ view: fresh, confirmed: unalteredScheduleSinks(merged.confirmed, input) });
      sent = true;
      const receipt = await saveBackupConfig(input);
      if (!isCurrent()) return;
      const result = acceptView(receipt, input);
      if (result.confirmed.size !== 3 || result.draft.conflicts.length ||
        receipt.scheduler.interval_secs !== scheduler.interval_secs ||
        receipt.scheduler.keep_last !== scheduler.keep_last ||
        receipt.scheduler.run_on_start !== scheduler.run_on_start) {
        setError(t('schedule.saveUnverified'));
        return;
      }
      updateDraft(blankDraft);
      setNotice(t('schedule.saved'));
    } catch (e) {
      if (isCurrent()) setError(localizedBackupError(e, t));
    } finally {
      if (sent && isCurrent()) updateDraft({ ...draftRef.current, secrets: emptySecrets });
      configBusy(false);
    }
  };

  const reload = async () => {
    if (!isCurrent() || updating.current || pushing.current !== null) return;
    setError(null);
    setNotice(null);
    configBusy(true);
    try {
      const fresh = await getBackupConfig();
      if (!isCurrent()) return;
      const result = acceptView(fresh);
      if (!result.cleared && !result.draft.conflicts.length) setNotice(t('schedule.reloaded'));
    } catch (e) {
      if (isCurrent()) setError(localizedBackupError(e, t));
    } finally {
      configBusy(false);
    }
  };

  const pushProblem = (sink: BackupSinkId, base: typeof saved, pending: typeof draft) =>
    schedulePushProblem(base.view, base.confirmed, pending.edits, pending.secrets, sink);
  const push = async (sink: BackupSinkId) => {
    const live = savedRef.current;
    if (!isCurrent() || live.view !== saved.view || updating.current || pushing.current !== null
      || pushProblem(sink, live, draftRef.current)) return;
    pushing.current = sink;
    const sent = live.view;
    const ownsResult = () => isCurrent() && sent === savedRef.current.view && !pushProblem(sink, savedRef.current, draftRef.current);
    setError(null);
    setNotice(null);
    setPushingSink(sink);
    try {
      const result = await pushNow(sink);
      if (!ownsResult()) return;
      if (result?.pushed === true && result.sink === sink) setNotice(t('schedule.pushed', { sink }));
      else setError(t('schedule.pushUnconfirmed'));
    } catch (e) {
      if (ownsResult()) setError(localizedBackupError(e, t));
    } finally {
      pushing.current = null;
      if (isCurrent()) setPushingSink(null);
    }
  };

  return {
    saved, draft, view, confirmed, tg, s3, wd, edit, editScheduler, setSecret, secrets, resolve,
    save, reload, push, pushProblem, busy, pushingSink, error, notice,
  };
}
