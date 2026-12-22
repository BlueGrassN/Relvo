import { RefreshCcw, Route, Server, type LucideIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { PublicStatusResponse } from './statusApi';

type Breakdown = [label: string, count: number, color: string][];

function Counts({ icon: Icon, title, total, rows }: {
  icon: LucideIcon;
  title: string;
  total: number;
  rows: Breakdown;
}) {
  const { t, i18n } = useTranslation('status');
  const format = new Intl.NumberFormat(i18n.language);
  return (
    <section className="status-counts" aria-label={title}>
      <h2 className="flex items-center justify-between gap-3 text-sm font-medium">
        <span className="flex items-center gap-2">
          <Icon className="text-primary" size={17} aria-hidden />{title}
        </span>
        <strong className="text-xl font-semibold tabular-nums">{format.format(total)}</strong>
      </h2>
      <div className="status-strip" aria-hidden>
        {total > 0 && rows.map(([label, count, color]) => count > 0 && (
          <span key={label} style={{ width: (count / total * 100) + '%', background: color }} />
        ))}
      </div>
      {total > 0 ? (
        <dl className="flex flex-wrap gap-x-4 gap-y-1">
          {rows.map(([label, count, color], index) => (index === 0 || count > 0) && (
            <div key={label} className="flex items-baseline gap-1.5 text-sm">
              <dt className="flex items-center gap-1.5 text-muted-foreground">
                <span className="size-2 shrink-0 rounded-full" style={{ background: color }} />
                {label}
              </dt>
              <dd className="font-medium tabular-nums">{format.format(count)}</dd>
            </div>
          ))}
        </dl>
      ) : <span className="text-sm text-muted-foreground">{t('health.noRecords')}</span>}
    </section>
  );
}

export function StatusCounts({ data }: { data: PublicStatusResponse }) {
  const { t } = useTranslation('status');
  const { node_counts: nodes, route_counts: routes, sync_counts: sync } = data;
  return (
    <div className="rv-card status-breakdown">
      <Counts title={t('health.nodesTotal')} total={nodes.total} icon={Server} rows={[
        [t('health.nodesOnline'), nodes.online, 'var(--accent)'],
        [t('health.nodesOffline'), nodes.offline, 'var(--danger)'],
        [t('health.nodesDrain'), nodes.drain, 'var(--warning)'],
        [t('health.nodesPausedQuota'), nodes.paused_quota, 'var(--danger)'],
      ]} />
      <Counts title={t('health.routesTotal')} total={routes.total} icon={Route} rows={[
        [t('health.routesActive'), routes.active, 'var(--primary)'],
        [t('health.routesSuspended'), routes.suspended, 'var(--muted)'],
        [t('health.routesExpiredSuspended'), routes.expired_suspended, 'var(--warning)'],
        [t('health.routesQuotaExceeded'), routes.quota_exceeded, 'var(--danger)'],
        [t('health.routesUnavailable'), routes.suspended_extension, 'var(--status-violet)'],
      ]} />
      <Counts title={t('health.syncTotal')} total={sync.total} icon={RefreshCcw} rows={[
        [t('health.syncSynced'), sync.synced, 'var(--accent)'],
        [t('health.syncReceived'), sync.received, 'var(--primary)'],
        [t('health.syncBound'), sync.bound, 'var(--status-violet)'],
        [t('health.syncPending'), sync.pending, 'var(--warning)'],
        [t('health.syncFailed'), sync.failed, 'var(--danger)'],
      ]} />
    </div>
  );
}
