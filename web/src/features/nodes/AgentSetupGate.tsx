import type { ReactNode } from 'react';
import { Network } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { Panel, usePanel } from '../../components/shared/Panel';
import { formatHostPort } from '../../lib/hostPort';
import { useAgentSettings } from '../account/agentSettings';
import { RequestError } from '../account/management/shared';

export function AgentSetupGate({ onClose, children, creating }: {
  onClose: () => void;
  children: (address: string) => ReactNode;
  creating?: boolean;
}) {
  const { result } = useAgentSettings();
  const { t } = useTranslation('settings');
  const panel = usePanel(onClose);
  const navigate = useNavigate();
  if (result.data?.configured) return children(formatHostPort(result.data.host, result.data.port));
  return <Panel panel={panel} title={t('agent.title')} icon={Network}>
    <div className="rv-panel-body">
      {result.isError ? <RequestError error={result.error} retry={() => void result.refetch()} />
        : <p role="status">{t(result.isPending ? 'settings.accountSecurity.loading' : 'agent.required')}</p>}
    </div>
    <footer className="rv-panel-foot">
      <button type="button" className="rv-btn" onClick={panel.close}>{t('common:actions.cancel')}</button>
      {result.isSuccess && <button type="button" className="rv-btn rv-primary"
        onClick={() => panel.finish(() => void navigate(creating ? '/settings?from=nodes' : '/settings'))}>
        {t('agent.configure')}
      </button>}
    </footer>
  </Panel>;
}
