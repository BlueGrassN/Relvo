import { ArrowUpRight, Server } from 'lucide-react';
import { Link } from 'react-router';
import { useTranslation } from 'react-i18next';
import { DashboardArt } from './DashboardArt';
import type { NodeRow } from './dashboardApi';
import './nodes.css';

export function NodeSummary({ nodes, online, total, pending, error }: {
  nodes: readonly NodeRow[];
  online: number;
  total: number;
  pending: boolean;
  error: boolean;
}) {
  const { t } = useTranslation('settings');
  const complete = !error && !pending && total === nodes.length;
  const ready = complete && total > 0 && total === online;
  const hint = error ? t('dashboard.states.error') : pending ? t('dashboard.states.loading')
    : !complete ? t('dashboard.cards.pageScopedNote', { count: nodes.length })
    : !total ? t('dashboard.cards.noNodes')
    : ready ? t('dashboard.cards.allOnline') : t('dashboard.cards.inactive', { count: total - online });

  return (
    <Link to="/nodes" className="ov-fleet">
      <DashboardArt />
      <div className="ov-fleet-copy">
        <h2><Server size={17} aria-hidden />{t('dashboard.cards.nodesOnline')}</h2>
        <div className="ov-count" key={`${online}/${total}`}>
          {error ? '—' : pending ? '…' : <>{online}<span> / {total}</span></>}
        </div>
        {!error && !pending && nodes.length > 0 && (
          <div className="ov-stations" aria-hidden>
            {nodes.slice(0, 12).map(({ id, status }) => (
              <i key={id} className="ov-station" data-online={status === 'online'} />
            ))}
            {nodes.length > 12 && <small>+{nodes.length - 12}</small>}
          </div>
        )}
        <p data-level={ready ? 'ready' : (complete && !total) || pending ? 'idle' : 'check'}>{hint}</p>
        <span>{t('dashboard.monthly.manage')}<ArrowUpRight size={16} aria-hidden /></span>
      </div>
    </Link>
  );
}
