import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { ArchiveRestore, ArrowLeft, CalendarClock, Download, Eye, EyeOff, ShieldCheck } from 'lucide-react';
import { FormField } from '@/components/shared/FormField';
import { useShellContext } from '@/app/shellContext';
import {
  downloadBlob,
  exportBackup,
  localizedBackupError,
  stageRestore,
  validateRestore,
  type RestoreDryRunReport,
} from './api';
import {
  MAX_BUNDLE_BYTES,
  MAX_PASSPHRASE_BYTES,
  MIN_PASSPHRASE_BYTES,
  fallbackBackupFilename,
  formatBytes,
  passphraseByteLength,
  isBackupFileTooLarge,
  localizedPassphraseProblem,
  sanitizeDownloadFilename,
  validatePassphrase,
} from './backupLogic';
import { BackupRestoreDecision, BackupScopeNotice, type RestoreReceiptDisplay } from './BackupRestoreDecision';
import { BackupSchedulePanel } from './BackupSchedulePanel';
import { useBackupScheduleScope } from './useBackupScheduleScope';

import './backup.css';

/**
 * Backup & restore page (admin console; CA key material).
 *
 * All requests go through `features/backup/api.ts`. Passphrases
 * stay in component state and are cleared after each request.
 * Server authorization is authoritative; the client role check
 * only disables forms early.
 */
export function BackupPage() {
  const { t } = useTranslation('backup');
  const scope = useBackupScheduleScope();
  const { registerPaletteCommand } = useShellContext();

  useEffect(
    () =>
      registerPaletteCommand({
        id: 'backup.open',
        labelKey: 'title',
        labelNs: 'backup',
        path: '/backup',
      }),
    [registerPaletteCommand],
  );

  // Remount the native file input, drafts and receipt together on any change
  // of authority, including a switch away and back to the same account.
  return (
    <div className="rv-page bk-page">
      <header className="rv-page-head">
        <div>
          {scope.authorized && (
            <Link className="mb-1 inline-flex min-h-9 items-center gap-1.5 text-sm font-medium text-primary hover:underline" to="/settings">
              <ArrowLeft size={16} aria-hidden />{t('backToSettings')}
            </Link>
          )}
          <h1 className="rv-title">{t('title')}</h1>
          <BackupScopeNotice />
        </div>
        <span className="rv-badge text-accent"><ShieldCheck size={15} aria-hidden />{t('encrypted')}</span>
      </header>
      <ManualBackupForms key={scope.authorized ? `${scope.actor}:${scope.epoch}` : 'blocked'} scope={scope} />
    </div>
  );
}

const tasks = [
  ['export', Download],
  ['schedule', CalendarClock],
  ['restore', ArchiveRestore],
] as const;

function ManualBackupForms({ scope }: { scope: ReturnType<typeof useBackupScheduleScope> }) {
  const { t } = useTranslation('backup');
  const blocked = !scope.authorized;
  const [search, setSearch] = useSearchParams();
  const task = tasks.find(([id]) => id === search.get('tab'))?.[0] ?? 'export';
  const [scheduleOpened, setScheduleOpened] = useState(task === 'schedule');
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const isCurrent = () => mounted.current && !blocked && scope.current(scope.epoch);

  /* Export state */
  const [password, setPassword] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  /* Restore state */
  const fileInput = useRef<HTMLInputElement>(null);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restorePassword, setRestorePassword] = useState('');
  const [showRestorePassword, setShowRestorePassword] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [staging, setStaging] = useState(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [report, setReport] = useState<RestoreDryRunReport | null>(null);
  const [confirmStage, setConfirmStage] = useState(false);
  const [stageReceipt, setStageReceipt] = useState<RestoreReceiptDisplay | null>(null);

  const passphraseHint = t('validation.passwordByteRange', {
    min: MIN_PASSPHRASE_BYTES,
    max: MAX_PASSPHRASE_BYTES,
  });
  const hintFor = (value: string) => value ? t('validation.length', {
    count: passphraseByteLength(value), min: MIN_PASSPHRASE_BYTES, max: MAX_PASSPHRASE_BYTES,
  }) : passphraseHint;
  const passwordProblem = (value: string): string | null => {
    const problem = validatePassphrase(value);
    return problem ? localizedPassphraseProblem(problem, t) : null;
  };

  const submitExport = async () => {
    if (!isCurrent()) return;
    setExportError(null);
    setExportNotice(null);
    const problem = passwordProblem(password);
    if (problem) {
      setExportError(problem);
      document.getElementById('bk-export-password')?.focus();
      return;
    }
    if (password !== passwordConfirm) {
      setExportError(t('validation.passwordMismatch'));
      document.getElementById('bk-export-confirm')?.focus();
      return;
    }
    setExportBusy(true);
    try {
      const result = await exportBackup(password);
      if (!isCurrent()) return;
      const filename =
        sanitizeDownloadFilename(result.filename) || fallbackBackupFilename(new Date());
      downloadBlob(result.blob, filename);
      setExportNotice(t('export.downloadStarted'));
    } catch (e) {
      setExportError(localizedBackupError(e, t));
    } finally {
      setPassword('');
      setPasswordConfirm('');
      setShowPassword(false);
      setShowConfirm(false);
      setExportBusy(false);
    }
  };

  const pickRestoreFile = (file: File | null) => {
    setRestorePassword('');
    setShowRestorePassword(false);
    setRestoreError(null);
    setReport(null);
    setConfirmStage(false);
    if (file && isBackupFileTooLarge(file.size)) {
      setRestoreFile(null);
      setRestoreError(t('validation.fileTooLarge', { max: formatBytes(MAX_BUNDLE_BYTES) }));
      return;
    }
    setRestoreFile(file);
  };

  const submitDryRun = async () => {
    if (!isCurrent()) return;
    setRestoreError(null);
    if (!restoreFile) {
      setRestoreError(t('restore.noFile'));
      document.getElementById('bk-restore-file')?.focus();
      return;
    }
    const problem = passwordProblem(restorePassword);
    if (problem) {
      setRestoreError(problem);
      document.getElementById('bk-restore-password')?.focus();
      return;
    }
    setVerifying(true);
    try {
      const result = await validateRestore(restoreFile, restorePassword, isCurrent);
      if (!isCurrent()) return;
      setReport(result);
      setConfirmStage(false);
    } catch (e) {
      setReport(null);
      setRestoreError(localizedBackupError(e, t));
    } finally {
      setRestorePassword('');
      setShowRestorePassword(false);
      setVerifying(false);
    }
  };

  const submitStage = async () => {
    if (!isCurrent()) return;
    setRestoreError(null);
    if (!restoreFile || !report?.ca_verified || report.requires_offline_import || !confirmStage) return;
    const problem = passwordProblem(restorePassword);
    if (problem) {
      setRestoreError(problem);
      document.getElementById('bk-restore-password')?.focus();
      return;
    }
    setStaging(true);
    try {
      const result = await stageRestore(restoreFile, restorePassword, isCurrent);
      if (!isCurrent()) return;
      setConfirmStage(false);
      setReport(null);
      setStageReceipt({
        fileName: restoreFile.name,
        archiveCreatedAt: result.validation.manifest.created_at_unix,
      });
    } catch (e) {
      setRestoreError(localizedBackupError(e, t));
    } finally {
      setRestorePassword('');
      setShowRestorePassword(false);
      setStaging(false);
    }
  };

  const eyeButton = (shown: boolean, toggle: () => void, label: string) => (
    <button
      type="button"
      className="rv-icon-btn"
      aria-label={label}
      title={label}
      aria-pressed={shown}
      onClick={toggle}
    >
      {shown ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
    </button>
  );

  const busy = exportBusy || verifying || staging;

  const changeTask = (next: typeof task) => {
    if (busy || next === task) return;
    setPassword('');
    setPasswordConfirm('');
    setShowPassword(false);
    setShowConfirm(false);
    if (task === 'restore') {
      pickRestoreFile(null);
      if (fileInput.current) fileInput.current.value = '';
    }
    setExportError(null);
    setExportNotice(null);
    if (next === 'schedule') setScheduleOpened(true);
    setSearch((params) => {
      if (next === 'export') params.delete('tab');
      else params.set('tab', next);
      return params;
    }, { replace: true });
  };

  useEffect(() => {
    if (report?.ca_verified) document.getElementById('bk-checks')?.focus();
  }, [report]);

  const restoreField = (
    <FormField id="bk-restore-password" label={t(report?.ca_verified ? 'restore.confirmPassphrase' : 'restore.passphrase')} hint={hintFor(restorePassword)}>
      <div className="bk-password">
        <input
          id="bk-restore-password"
          aria-describedby="bk-restore-password-hint"
          type={showRestorePassword ? 'text' : 'password'}
          autoComplete="new-password"
          className="rv-field"
          value={restorePassword}
          onChange={(e) => setRestorePassword(e.target.value)}
        />
        {eyeButton(showRestorePassword, () => setShowRestorePassword((v) => !v), showRestorePassword ? t('export.hidePassword') : t('export.showPassword'))}
      </div>
    </FormField>
  );

  return (
    <div className="bk-manual">
      <div role="group" className="bk-tasks" aria-label={t('title')}>
        {tasks.map(([id, Icon]) => (
          <button type="button" disabled={blocked || busy} aria-pressed={task === id}
            key={id} id={'bk-task-' + id} onClick={() => changeTask(id)}>
            <Icon size={17} aria-hidden />{t('tasks.' + id)}
          </button>
        ))}
      </div>
      {(scheduleOpened || task === 'schedule') && (
        <div hidden={task !== 'schedule'}>
          <BackupSchedulePanel />
        </div>
      )}
      {blocked ? (
        <p role="alert" className="bk-message bg-danger/10 text-danger">
          {t('forbiddenNotice')}
        </p>
      ) : null}

      <section hidden={task !== 'export'} aria-label={t('export.title')} className="rv-card bk-panel">
        <div className="rv-card-head">
          <h2>{t('export.title')}</h2>
        </div>
        <form className="bk-form" onSubmit={(event) => {
          event.preventDefault();
          if (!busy) void submitExport();
        }}>
          <p className="bk-message bg-warning/10 text-warning">
            {t('export.caWarning')}
          </p>
          <fieldset disabled={blocked || busy} className="bk-fields">
            <FormField id="bk-export-password" label={t('export.password')} hint={hintFor(password)}>
              <div className="bk-password">
                <input
                  id="bk-export-password"
                  aria-describedby="bk-export-password-hint"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  className="rv-field"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                {eyeButton(showPassword, () => setShowPassword((v) => !v), showPassword ? t('export.hidePassword') : t('export.showPassword'))}
              </div>
            </FormField>
            <FormField id="bk-export-confirm" label={t('export.passwordConfirm')}>
              <div className="bk-password">
                <input
                  id="bk-export-confirm"
                  type={showConfirm ? 'text' : 'password'}
                  autoComplete="new-password"
                  className="rv-field"
                  value={passwordConfirm}
                  onChange={(e) => setPasswordConfirm(e.target.value)}
                />
                {eyeButton(showConfirm, () => setShowConfirm((v) => !v), showConfirm ? t('export.hidePassword') : t('export.showPassword'))}
              </div>
            </FormField>
          </fieldset>
          {exportError ? (
            <p role="alert" className="bk-message bg-danger/10 text-danger">{exportError}</p>
          ) : null}
          {exportNotice ? (
            <p role="status" className="bk-message bg-accent/10 text-accent">{exportNotice}</p>
          ) : null}
          <button type="submit" className="rv-btn rv-primary" disabled={blocked || busy} aria-busy={exportBusy}>
            <Download aria-hidden />{exportBusy ? t('export.submitting') : t('export.encrypted')}
          </button>
        </form>
      </section>

      <section hidden={task !== 'restore'} aria-label={t('restore.title')} className="rv-card bk-panel">
        <div className="rv-card-head">
          <h2>{t('restore.title')}</h2>
        </div>
        <div className="bk-form">
          <p className="text-sm text-muted-foreground">{t('restore.doNotClose')}</p>
          <fieldset disabled={blocked || busy} className="space-y-3">
            <FormField id="bk-restore-file" label={t('restore.selectFile')} hint={t('restore.fileHint', { max: formatBytes(MAX_BUNDLE_BYTES) })}>
              <input
                ref={fileInput}
                id="bk-restore-file"
                type="file"
                aria-describedby="bk-restore-file-hint"
                className="rv-field bk-file"
                onChange={(e) => pickRestoreFile(e.target.files?.[0] ?? null)}
              />
            </FormField>
            {restoreFile ? <p className="text-xs text-accent">{restoreFile.name} ({formatBytes(restoreFile.size)})</p> : null}
            {!report?.ca_verified && restoreField}
          </fieldset>

          {!report?.ca_verified && <button type="button" className="rv-btn rv-primary" disabled={blocked || busy} aria-busy={verifying} onClick={() => void submitDryRun()}>
            <ShieldCheck aria-hidden />{verifying ? t('restore.verifying') : t('restore.dryRun')}
          </button>}
          {!report?.ca_verified && restoreError && <p role="alert" className="bk-message bg-danger/10 text-danger">{restoreError}</p>}
          <BackupRestoreDecision
            report={report}
            confirmed={confirmStage}
            onConfirm={setConfirmStage}
            disabled={blocked || busy}
            staging={staging}
            receipt={stageReceipt}
            onStage={() => void submitStage()}
          >
            <fieldset disabled={blocked || busy}>{restoreField}</fieldset>
            {restoreError && <p role="alert" className="text-sm text-danger">{restoreError}</p>}
          </BackupRestoreDecision>
        </div>
      </section>
    </div>
  );
}
