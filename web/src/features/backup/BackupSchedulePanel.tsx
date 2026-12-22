import { ChevronDown, Cloud, HardDrive, Save, Send, Upload } from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '@/components/shared/FormField';
import { useBackupScheduleScope } from './useBackupScheduleScope';
import { getBackupConfig, localizedBackupError, type BackupConfigView, type BackupSinkId } from './api';
import { MAX_PASSPHRASE_BYTES, MIN_PASSPHRASE_BYTES } from './backupLogic';
import { useScheduleEditor } from './useScheduleEditor';
import { ScheduleConflicts } from './ScheduleConflicts';
import { displayScheduler } from './scheduleDraft';

const inputClass = 'rv-field';
const buttonClass = 'rv-btn rv-primary';
const smallButtonClass = 'rv-btn';

/** No editable form exists until this authenticated opening loads a redacted view. */
export function BackupSchedulePanel() {
  const { t } = useTranslation('backup');
  const scope = useBackupScheduleScope();
  return (
    <section aria-label={t('schedule.title')} className="rv-card bk-panel">
      <div className="rv-card-head">
        <h2>{t('schedule.title')}</h2>
      </div>
      <div className="bk-form">
        {scope.actor ? <ScheduleLoader key={scope.actor} scope={scope} /> : <p role="alert">{t('forbiddenNotice')}</p>}
      </div>
    </section>
  );
}

type LoadResult = { epoch: number; view: BackupConfigView } | { epoch: number; error: unknown };

function ScheduleLoader({ scope: { epoch, authorized, current } }: { scope: ReturnType<typeof useBackupScheduleScope> }) {
  const { t } = useTranslation('backup');
  const [result, setResult] = useState<LoadResult | null>(null);
  const [request, setRequest] = useState<{ epoch: number } | null>(() => authorized ? { epoch } : null);
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const owns = useCallback((generation: number) => mounted.current && current(generation), [current]);

  useEffect(() => {
    if (!request) return;
    let cancelled = false;
    // Strict Mode replay must not send a second GET for the same opening.
    void Promise.resolve().then(async () => {
      if (cancelled || !owns(request.epoch)) return;
      try {
        const view = await getBackupConfig();
        if (!cancelled && owns(request.epoch)) setResult({ epoch: request.epoch, view });
      } catch (error) {
        if (!cancelled && owns(request.epoch)) setResult({ epoch: request.epoch, error });
      }
    });
    return () => { cancelled = true; };
  }, [request, owns]);

  if (authorized && result?.epoch === epoch && 'view' in result) {
    return <LoadedSchedule key={epoch} initial={result.view} isCurrent={() => owns(epoch)} />;
  }
  const failed = result?.epoch === epoch && 'error' in result ? result : null;
  if (authorized && !failed && request?.epoch === epoch) return <p role="status">{t('app.loading', { ns: 'common' })}</p>;
  return (
    <div className="space-y-2">
      <p role="alert">{failed ? localizedBackupError(failed.error, t) : t('schedule.statusUnavailable')}</p>
      {authorized ? <button type="button" className={smallButtonClass} onClick={() => {
        if (!owns(epoch)) return;
        setResult(null);
        setRequest({ epoch });
      }}>{t('actions.reload', { ns: 'common' })}</button> : null}
    </div>
  );
}

const frequencies = [
  ['3600', 'hourly'], ['21600', 'sixHours'], ['43200', 'twelveHours'],
  ['86400', 'daily'], ['604800', 'weekly'],
] as const;

function BackupFrequency({ value, change }: { value: string; change: (seconds: string) => void }) {
  const { t } = useTranslation('backup');
  const [manual, setManual] = useState(false);
  const custom = manual || !frequencies.some(([seconds]) => seconds === value);
  return (
    <div className="space-y-2">
      <FormField id="bk-frequency" label={t('schedule.frequency')}>
        <select id="bk-frequency" value={custom ? 'custom' : value} className={inputClass}
          onChange={(event) => {
            const next = event.target.value;
            setManual(next === 'custom');
            if (next !== 'custom') change(next);
          }}>
          {frequencies.map(([seconds, key]) => (
            <option key={key} value={seconds}>{t('schedule.' + key)}</option>
          ))}
          <option value="custom">{t('schedule.custom')}</option>
        </select>
      </FormField>
      {custom && (
        <FormField id="bk-interval" label={t('schedule.intervalSeconds')}>
          <input id="bk-interval" className={inputClass} inputMode="numeric" value={value}
            onChange={(event) => change(event.target.value)} />
        </FormField>
      )}
    </div>
  );
}

function ScheduleStatus({ last }: { last: BackupConfigView['last_run'] }) {
  const { t, i18n } = useTranslation('backup');
  const names = (sinks: BackupSinkId[]) => sinks.map(sink =>
    t(sink === 'telegram' ? 'schedule.tg.title' : `schedule.${sink}.title`)).join(' · ');
  const time = last && new Date(last.finished_at_unix * 1000);
  return (
    <section className="space-y-1 rounded-xl bg-background p-3 text-sm" id="bk-last-run" aria-live="polite">
      <div className="flex flex-wrap items-center justify-between gap-1">
        <h3 className="font-medium">{t('lastRun.title')}</h3>
        {time && <time dateTime={time.toISOString()} className="text-xs text-muted-foreground">
          {time.toLocaleString(i18n.resolvedLanguage)}
        </time>}
      </div>
      {last ? (
        <>
          <p className={last.outcome === 'completed' ? 'text-accent' : 'text-danger'}>{t(`lastRun.${last.outcome}`)}</p>
          {last.failed_sinks.length > 0 && <p className="text-danger">{t('lastRun.failed', { sinks: names(last.failed_sinks) })}</p>}
          {last.pushed.length > 0 && <p>{t('lastRun.pushed', { sinks: names(last.pushed) })}</p>}
        </>
      ) : <p className="text-muted-foreground">{t('lastRun.empty')}</p>}
    </section>
  );
}

function LoadedSchedule({ initial, isCurrent }: { initial: BackupConfigView; isCurrent: () => boolean }) {
  const { t } = useTranslation('backup');
  const {
    saved, draft, view, confirmed, tg, s3, wd, edit, editScheduler, setSecret, secrets, resolve,
    save, reload, push, pushProblem, busy, pushingSink, error, notice,
  } = useScheduleEditor(initial, isCurrent);
  const { interval_secs, keep_last, run_on_start } = displayScheduler(view, draft.scheduler);

  const sinkStatus = (sink: BackupSinkId) => t(confirmed.has(sink)
    ? view[sink].configured ? 'schedule.secretConfigured' : 'schedule.secretNotConfigured'
    : 'schedule.secretUnverified');
  const pushControl = (sink: BackupSinkId) => {
    const problem = pushProblem(sink, saved, draft);
    const hint = 'bk-' + sink + '-push';
    return (
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className={smallButtonClass} disabled={busy || pushingSink !== null || problem !== null}
          aria-describedby={problem ? hint : undefined} onClick={() => void push(sink)}>
          <Upload aria-hidden />{pushingSink === sink ? t('schedule.pushing') : t('schedule.pushNow')}
        </button>
        {problem ? <p id={hint} className="text-xs text-muted-foreground">{t('schedule.' + problem)}</p> : null}
      </div>
    );
  };

  return (
    <>
      <ScheduleStatus last={view.last_run} />
      <fieldset disabled={busy} className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-3">
          <BackupFrequency value={interval_secs} change={(seconds) => editScheduler({ interval_secs: seconds })} />
          <FormField id="bk-keep" label={t('schedule.keepLast')}>
            <input id="bk-keep" className={inputClass} inputMode="numeric" value={keep_last}
              onChange={(e) => editScheduler({ keep_last: e.target.value })} />
          </FormField>
          <div className="flex items-start sm:pt-9">
            <label className="flex items-center gap-1.5 text-sm">
              <input type="checkbox" id="bk-run-on-start" checked={run_on_start}
                onChange={(e) => editScheduler({ run_on_start: e.target.checked })} className="size-4" />
              {t('schedule.runOnStart')}
            </label>
          </div>
        </div>
        <p className={view.has_backup_passphrase ? 'text-sm text-accent' : 'bk-message bg-warning/10 text-warning'} id="bk-passphrase-status" role="status">
          {t(view.has_backup_passphrase ? 'schedule.passphraseSet' : 'schedule.passphraseRequired')}
        </p>
        <details open={!view.has_backup_passphrase || undefined}>
          <summary className="mb-2 text-sm text-primary">{t(view.has_backup_passphrase ? 'schedule.changePassphrase' : 'schedule.setPassphrase')}</summary>
          <FormField id="bk-schedule-passphrase" label={t('schedule.passphrase')}
            hint={t('schedule.passphraseHint', { min: MIN_PASSPHRASE_BYTES, max: MAX_PASSPHRASE_BYTES })}>
            <input id="bk-schedule-passphrase" type="password" autoComplete="off" className={inputClass} value={secrets.passphrase}
              aria-describedby="bk-schedule-passphrase-hint" onChange={(e) => setSecret('passphrase', e.target.value)} />
          </FormField>
        </details>

        <h3 className="font-semibold">{t('schedule.destinations')}</h3>
        <details className="bk-sink">
          <summary>
            <Send size={18} aria-hidden />
            <span>{t('schedule.tg.title')}</span>
            <span className="rv-badge" data-active={tg.enabled && confirmed.has('telegram') && view.telegram.configured}>
              {t(tg.enabled ? 'schedule.on' : 'schedule.off')} · {sinkStatus('telegram')}
            </span>
            <ChevronDown size={16} aria-hidden />
          </summary>
          <div className="rv-enter space-y-4 p-4">
            <label className="flex items-center gap-1.5 text-sm">
              <input type="checkbox" checked={tg.enabled} onChange={(e) => edit('telegram', { enabled: e.target.checked })} className="size-4" />
              {t('schedule.enablePush', { target: t('schedule.tg.title') })}
            </label>
            <div className="grid gap-3 sm:grid-cols-3">
              <FormField id="bk-tg-chat" label={t('schedule.tg.chatId')}>
                <input id="bk-tg-chat" className={inputClass} value={tg.chat_id} onChange={(e) => edit('telegram', { chat_id: e.target.value })} />
              </FormField>
              <FormField id="bk-tg-token" label={t('schedule.tg.botToken')} hint={t('schedule.secretKeepExisting')}>
                <input id="bk-tg-token" type="password" autoComplete="off" className={inputClass} value={secrets.bot_token}
                  onChange={(e) => setSecret('bot_token', e.target.value)} />
              </FormField>
              <FormField id="bk-tg-api" label={t('schedule.tg.apiBase')}>
                <input id="bk-tg-api" className={inputClass} value={tg.api_base ?? ''} onChange={(e) => edit('telegram', { api_base: e.target.value || undefined })} />
              </FormField>
            </div>
            {pushControl('telegram')}
          </div>
        </details>

        <details className="bk-sink">
          <summary>
            <Cloud size={18} aria-hidden />
            <span>{t('schedule.s3.title')}</span>
            <span className="rv-badge" data-active={s3.enabled && confirmed.has('s3') && view.s3.configured}>
              {t(s3.enabled ? 'schedule.on' : 'schedule.off')} · {sinkStatus('s3')}
            </span>
            <ChevronDown size={16} aria-hidden />
          </summary>
          <div className="rv-enter space-y-4 p-4">
            <label className="flex items-center gap-1.5 text-sm">
              <input type="checkbox" checked={s3.enabled} onChange={(e) => edit('s3', { enabled: e.target.checked })} className="size-4" />
              {t('schedule.enablePush', { target: t('schedule.s3.title') })}
            </label>
            <div className="grid gap-3 sm:grid-cols-3">
              <FormField id="bk-s3-endpoint" label={t('schedule.s3.endpoint')}>
                <input id="bk-s3-endpoint" className={inputClass} value={s3.endpoint} onChange={(e) => edit('s3', { endpoint: e.target.value })} />
              </FormField>
              <FormField id="bk-s3-bucket" label={t('schedule.s3.bucket')}>
                <input id="bk-s3-bucket" className={inputClass} value={s3.bucket} onChange={(e) => edit('s3', { bucket: e.target.value })} />
              </FormField>
              <FormField id="bk-s3-prefix" label={t('schedule.s3.prefix')}>
                <input id="bk-s3-prefix" className={inputClass} value={s3.prefix ?? ''} onChange={(e) => edit('s3', { prefix: e.target.value })} />
              </FormField>
              <FormField id="bk-s3-region" label={t('schedule.s3.region')}>
                <input id="bk-s3-region" className={inputClass} value={s3.region ?? ''} onChange={(e) => edit('s3', { region: e.target.value || undefined })} />
              </FormField>
              <FormField id="bk-s3-access" label={t('schedule.s3.accessKeyId')}>
                <input id="bk-s3-access" className={inputClass} value={s3.access_key_id} onChange={(e) => edit('s3', { access_key_id: e.target.value })} />
              </FormField>
              <FormField id="bk-s3-secret" label={t('schedule.s3.secretKey')} hint={t('schedule.secretKeepExisting')}>
                <input id="bk-s3-secret" type="password" autoComplete="off" className={inputClass} value={secrets.secret_access_key}
                  onChange={(e) => setSecret('secret_access_key', e.target.value)} />
              </FormField>
            </div>
            <label className="flex items-center gap-1.5 text-sm">
              <input type="checkbox" checked={s3.path_style} onChange={(e) => edit('s3', { path_style: e.target.checked })} className="size-4" />
              {t('schedule.s3.pathStyle')}
            </label>
            {pushControl('s3')}
          </div>
        </details>

        <details className="bk-sink">
          <summary>
            <HardDrive size={18} aria-hidden />
            <span>{t('schedule.webdav.title')}</span>
            <span className="rv-badge" data-active={wd.enabled && confirmed.has('webdav') && view.webdav.configured}>
              {t(wd.enabled ? 'schedule.on' : 'schedule.off')} · {sinkStatus('webdav')}
            </span>
            <ChevronDown size={16} aria-hidden />
          </summary>
          <div className="rv-enter space-y-4 p-4">
            <label className="flex items-center gap-1.5 text-sm">
              <input type="checkbox" checked={wd.enabled} onChange={(e) => edit('webdav', { enabled: e.target.checked })} className="size-4" />
              {t('schedule.enablePush', { target: t('schedule.webdav.title') })}
            </label>
            <div className="grid gap-3 sm:grid-cols-3">
              <FormField id="bk-wd-url" label={t('schedule.webdav.baseUrl')}>
                <input id="bk-wd-url" className={inputClass} value={wd.base_url} onChange={(e) => edit('webdav', { base_url: e.target.value })} />
              </FormField>
              <FormField id="bk-wd-user" label={t('schedule.webdav.username')}>
                <input id="bk-wd-user" className={inputClass} value={wd.username} onChange={(e) => edit('webdav', { username: e.target.value })} />
              </FormField>
              <FormField id="bk-wd-pass" label={t('schedule.webdav.password')} hint={t('schedule.secretKeepExisting')}>
                <input id="bk-wd-pass" type="password" autoComplete="off" className={inputClass} value={secrets.password}
                  onChange={(e) => setSecret('password', e.target.value)} />
              </FormField>
            </div>
            <label className="flex items-center gap-1.5 text-sm">
              <input type="checkbox" checked={wd.allow_http} onChange={(e) => edit('webdav', { allow_http: e.target.checked })} className="size-4" />
              {t('schedule.webdav.allowHttp')}
            </label>
            {pushControl('webdav')}
          </div>
        </details>
      </fieldset>

      {draft.conflicts.length > 0 && <ScheduleConflicts conflicts={draft.conflicts} busy={busy} resolve={resolve} />}
      {error ? (
        <p role="alert" className="bk-message bg-danger/10 text-danger">{error}</p>
      ) : null}
      {notice ? (
        <p role="status" className="bk-message bg-accent/10 text-accent">{notice}</p>
      ) : null}

      <div className="flex flex-wrap justify-end gap-2">
        <button type="button" id="bk-reload" className={smallButtonClass}
          disabled={busy || pushingSink !== null} onClick={() => void reload()}>
          {t('actions.reload', { ns: 'common' })}
        </button>
        <button type="button" id="bk-save" className={buttonClass}
          disabled={busy || pushingSink !== null || draft.conflicts.length > 0} onClick={() => void save()}>
          <Save aria-hidden />{busy ? t('schedule.saving') : t('schedule.save')}
        </button>
      </div>
    </>
  );
}
