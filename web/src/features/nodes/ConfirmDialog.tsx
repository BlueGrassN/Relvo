import { useTranslation } from 'react-i18next';
import { TriangleAlert } from 'lucide-react';
import { Panel, usePanel } from '../../components/shared/Panel';

export interface ConfirmDialogProps {
  title: string;
  body: string;
  confirmLabel?: string;
  pending?: boolean;
  error?: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({ title, body, confirmLabel, pending, error, onConfirm, onCancel }: ConfirmDialogProps) {
  const { t } = useTranslation('common');
  const panel = usePanel(onCancel);
  return (
    <Panel panel={panel} role="alertdialog" icon={TriangleAlert} title={title} busy={pending}>
      <div className="rv-panel-body">
        <p>{body}</p>
        {error && <p role="alert" className="mt-3 text-danger">{error}</p>}
      </div>
      <footer className="rv-panel-foot">
        <button type="button" data-initial-focus onClick={panel.close} disabled={pending} className="rv-btn">
          {t('actions.cancel')}
        </button>
        <button type="button" onClick={onConfirm} disabled={pending} className="rv-btn rv-danger">
          {confirmLabel ?? t('actions.delete')}
        </button>
      </footer>
    </Panel>
  );
}
