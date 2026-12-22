import { ListChecks } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Panel, usePanel } from '../../components/shared/Panel';
import type { BatchMode } from './api';

interface Props {
  disabled: boolean;
  busy: boolean;
  describedBy?: string;
  mode: BatchMode;
  count: number;
  rejected: number;
  unchecked: number;
  template: boolean;
  onCommit: () => void;
}

// Direct templates already have a mandatory confirmation checkbox, tied to
// this exact preview. Other formats use the same scope in a review dialog.
export function ImportCommit({ disabled, busy, describedBy, mode, count, rejected, unchecked, template, onCommit }: Props) {
  const { t } = useTranslation('import');
  const [open, setOpen] = useState(false);
  const panel = usePanel(() => setOpen(false));
  return (
    <>
      <button type="button" className="rv-btn rv-primary" disabled={disabled} aria-busy={busy}
        aria-describedby={describedBy} aria-haspopup={template ? undefined : 'dialog'}
        onClick={() => template ? onCommit() : setOpen(true)}>
        {busy ? t('actions.committing') : t('commit')}
      </button>
      {open && !disabled && (
        <Panel panel={panel} icon={ListChecks} title={t('mode.review')}>
          <div className="rv-panel-body space-y-3">
            <p className="font-medium">{t('commitScopeHint', { count })}</p>
            {rejected > 0 && <p>{t('mode.excluded', { count: rejected })}</p>}
            <p>{t(mode === 'atomic' ? 'mode.hintAtomic' : 'mode.hintBestEffort')}</p>
            {unchecked > 0 && <p className="imp-warning">{t('mode.unchecked', { count: unchecked })}</p>}
          </div>
          <footer className="rv-panel-foot">
            <button type="button" data-initial-focus className="rv-btn" onClick={panel.close}>
              {t('common:actions.cancel')}
            </button>
            <button type="button" className="rv-btn rv-primary" onClick={() => { setOpen(false); onCommit(); }}>
              {t('mode.submit', { count })}
            </button>
          </footer>
        </Panel>
      )}
    </>
  );
}
