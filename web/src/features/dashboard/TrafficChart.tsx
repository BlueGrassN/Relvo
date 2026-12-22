import { ArrowRight, ChartSpline, CircleAlert, RefreshCw } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { TrafficPlot } from './TrafficPlot';
import { forwardingSeries, utcSeries } from './trafficSeries';
import type { BucketType, ChartPoint } from './aggregate';
import { NetworkIllustration } from './NetworkIllustration';

export interface TrafficChartProps {
  points: readonly ChartPoint[];
  bucket: BucketType;
  onBucketChange: (bucket: BucketType) => void;
  loading: boolean;
  error: boolean;
  onRetry: () => void;
  footnote?: string;
  admin: boolean;
  asOf?: number;
  workspace?: string | null;
  network?: ReactNode;
  routeError?: boolean;
  nodeError?: boolean;
  setup?: 'node' | 'offline' | 'group' | 'groupError' | 'route' | 'portal';
  ingressGroupId?: string;
}

const windows = { minute: 'bucketMinute', hour: 'bucketHour', day: 'bucketDay' } as const;

export function TrafficChart({
  points, bucket, onBucketChange, loading, error, onRetry, footnote, admin, setup, ingressGroupId,
  asOf = 0, workspace, network, routeError, nodeError,
}: TrafficChartProps) {
  const { t } = useTranslation('settings');
  const routes = points.filter(p => p.billed !== null || p.wire !== null);
  const forward = admin ? forwardingSeries(points, bucket) : [];
  const paired = admin && !!network;
  const destination = !admin ? '/portal' : setup === 'node' || setup === 'offline' ? '/nodes'
    : setup === 'route' ? '/routes' : '/nodes?tab=groups';

  const ruleChart = error || routeError ? (
    <div role="alert" className="rv-empty grow">
      <CircleAlert size={24} className="text-danger" aria-hidden />
      <span>{t('dashboard.states.error')}</span>
      <button type="button" onClick={onRetry} className="rv-btn">
        <RefreshCw size={14} aria-hidden /> {t('dashboard.states.retry')}
      </button>
    </div>
  ) : loading ? (
    <div className="rv-empty grow" role="status">
      <RefreshCw className="motion-safe:animate-spin text-primary" size={18} aria-hidden />
      {t('dashboard.states.loading')}
    </div>
  ) : routes.length === 0 ? (
    <div key={bucket} className="ov-chart-empty">
      <NetworkIllustration />
      <h3 className="font-semibold text-base">{t('dashboard.chart.empty')}</h3>
      <p>{t('dashboard.chart.' + (setup ?? 'waiting') + 'Hint')}</p>
      {setup && (
        <Link to={destination} state={ingressGroupId ? { ingressGroupId } : undefined} className="rv-btn rv-primary">
          {t('dashboard.chart.' + (setup === 'groupError' ? 'group' : setup))} <ArrowRight size={16} aria-hidden />
        </Link>
      )}
    </div>
  ) : <TrafficPlot group="route" points={utcSeries(routes, bucket, asOf)} bucket={bucket} />;

  return <>
    <section className="rv-card ov-chart" data-comparison={paired}>
      <header className="rv-card-head border-b-0">
        <h2 className="flex items-center gap-2"><ChartSpline size={18} aria-hidden />{t('dashboard.chart.title')}</h2>
        <div className="ov-range" role="group" aria-label={t('dashboard.chart.range')}>
          {(Object.keys(windows) as BucketType[]).map(key => (
            <button key={key} type="button" onClick={() => onBucketChange(key)} aria-pressed={bucket === key}>
              {t('dashboard.chart.' + windows[key])}
            </button>
          ))}
        </div>
      </header>
      <div className="ov-traffic-grid">
        <div className="ov-traffic-side">
          <header><h3>{t('dashboard.chart.routeTitle')}</h3></header>
          <p className="ov-scope">
            {workspace ? <>{t('dashboard.chart.workspace')} <bdi>{workspace}</bdi></> : t('dashboard.chart.visibleRoutes')}
          </p>
          {ruleChart}
          {routes.length > 0 && <p className="ov-scope">{t('dashboard.chart.routeHintBilling')}</p>}
        </div>
        {paired && network}
      </div>
      <footer className="ov-chart-note">
        <p>{t('dashboard.chart.timezoneNote')} · {t('dashboard.chart.step.' + bucket)}</p>
        {footnote && <p className="text-warning" role="status">{footnote}</p>}
      </footer>
    </section>
    {admin && (paired || forward.length > 0) && <section className="rv-card ov-chart ov-node-chart">
      <header className="rv-card-head"><h2>{t('dashboard.chart.nodeTitle')}</h2></header>
      <p className="ov-scope">{t('dashboard.chart.nodeScope')}</p>
      {error || nodeError ? <div role="alert" className="rv-empty grow">
        {t('dashboard.states.error')}
        <button className="rv-btn" type="button" onClick={onRetry}>{t('dashboard.states.retry')}</button>
      </div> : loading ? <p role="status" className="rv-empty grow">{t('dashboard.states.loading')}</p>
        : forward.length ? <TrafficPlot group="node" points={forward} bucket={bucket} />
        : <p className="rv-empty grow">{t('dashboard.chart.empty')}</p>}
      <footer className="ov-chart-note">{t('dashboard.chart.nodeBilling')}</footer>
    </section>}
  </>;
}
