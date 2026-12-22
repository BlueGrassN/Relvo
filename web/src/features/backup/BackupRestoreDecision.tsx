import { useId, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { formatBytes } from './backupLogic';
import type { RestoreDryRunReport } from './api';

export function BackupScopeNotice() {
  const { t } = useTranslation('backup');
  return (
    <p className="rv-subtitle max-w-3xl">
      {t('scope.body')}
    </p>
  );
}

export interface RestoreReceiptDisplay {
  fileName: string;
  archiveCreatedAt: number;
}

interface BackupRestoreDecisionProps {
  children?: ReactNode;
  report: RestoreDryRunReport | null;
  confirmed: boolean;
  onConfirm: (confirmed: boolean) => void;
  disabled: boolean;
  staging: boolean;
  receipt: RestoreReceiptDisplay | null;
  onStage: () => void;
}

/** Display archive checks separately from the operator's post-restore checks. */
export function BackupRestoreDecision({
  report, confirmed, onConfirm, disabled, staging, receipt, onStage, children,
}: BackupRestoreDecisionProps) {
  const { t, i18n } = useTranslation('backup');
  const localTime = (timestamp: number) => {
    const date = new Date(timestamp * 1000);
    return Number.isFinite(date.getTime()) ? date.toLocaleString(i18n.language) : '—';
  };
  const activationNote = useId();
  const scopeNote = useId();
  const isolationNote = useId();
  if (!report && !receipt) return null;

  return (
    <>
      {report ? (
        <div className="rv-enter space-y-2 rounded-xl bg-background p-4 text-sm">
          <h3 id="bk-checks" tabIndex={-1} className="font-medium">{t('restore.result.title')}</h3>
          <p className="text-accent">{t('restore.result.decryptOk')}</p>
          <p className={report.ca_verified ? 'text-accent' : 'text-danger'}>{report.manifest && report.ca_verified ? t('restore.result.caOk') : t('restore.result.caFailed')}</p>
          <dl className="grid grid-cols-2 gap-3 pt-2 text-sm">
            <div><dt className="text-muted-foreground">{t('restore.result.createdAt')}</dt><dd>{localTime(report.manifest.created_at_unix)}</dd></div>
            <div><dt className="text-muted-foreground">{t('restore.result.databaseSize')}</dt><dd>{formatBytes(report.manifest.db_len)}</dd></div>
          </dl>
          <details>
            <summary className="text-primary">{t('restore.result.details')}</summary>
            <dl className="grid grid-cols-2 gap-3 pt-2 text-xs">
              <div><dt className="text-muted-foreground">{t('restore.result.timestamp')}</dt><dd>{report.manifest.created_at_unix}</dd></div>
              <div><dt className="text-muted-foreground">{t('restore.result.formatVersion')}</dt><dd>{report.manifest.format}</dd></div>
              <div><dt className="text-muted-foreground">{t('restore.result.backupEpoch')}</dt><dd className="break-all">{report.manifest.cluster_epoch}</dd></div>
              <div><dt className="text-muted-foreground">{t('restore.result.appVersion')}</dt><dd>{report.manifest.app_version}</dd></div>
              <div><dt className="text-muted-foreground">{t('restore.result.migrations')}</dt><dd className="break-all">{report.manifest.migrations.join(', ')}</dd></div>
            </dl>
          </details>
        </div>
      ) : null}
      <div className="space-y-3 rounded-xl border border-warning/30 bg-warning/10 p-4">
        <h3 className="font-medium text-warning">{t('restore.checklist')}</h3>
        <ul className="list-disc space-y-2 pl-5 text-sm">
          <li id={activationNote}>{t('restore.epochWarning')}</li>
          <li id={scopeNote}>{t('restore.preflightScope')}</li>
          <li id={isolationNote}>{t('restore.isolationWarning')}</li>
        </ul>
        {report?.requires_offline_import ? (
          <p role="status" className="font-medium">{t('restore.offlineImport')}</p>
        ) : report ? (
          <>
            <label className="flex items-start gap-1.5 text-sm">
              <input
                type="checkbox"
                checked={confirmed}
                disabled={disabled || !report.ca_verified}
                onChange={(e) => onConfirm(e.target.checked)}
                aria-describedby={`${activationNote} ${scopeNote} ${isolationNote}`}
                className="mt-0.5 size-4 shrink-0"
              />
              {t('restore.confirmCheckbox')}
            </label>
            {report.ca_verified && children}
            <button
              type="button"
              className="rv-btn rv-danger"
              disabled={disabled || !report.ca_verified || !confirmed}
              onClick={onStage}
            >
              {staging ? t('restore.staging') : t('restore.stage')}
            </button>
          </>
        ) : null}
      </div>
      {receipt ? (
        <div role="status" className="rv-enter space-y-2 rounded-xl bg-accent/10 p-4 text-accent">
          <h3 className="font-medium">{t('restore.lastStageReceipt')}</h3>
          <p>{t('restore.stagedFile')}: <bdi className="break-all">{receipt.fileName}</bdi></p>
          <p>{t('restore.result.createdAt')}: {localTime(receipt.archiveCreatedAt)} <small>({receipt.archiveCreatedAt})</small></p>
          <p>{t('restore.staged')}</p>
        </div>
      ) : null}
    </>
  );
}
