import { useQuery } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

import { formatBytes, type BucketType } from './aggregate';
import { fetchNodeInterfaces, type NodeRow } from './dashboardApi';
import { interfaceSeries, interfaceWindow, lastInterval } from './trafficSeries';
import { TrafficPlot } from './TrafficPlot';

type Props = {
  nodes: readonly NodeRow[];
  bucket: BucketType;
  asOf: number;
  operator: string;
  workspace: string | null;
};

/** Keep the selected machine separate from the workspace and its billing totals. */
export function InterfaceTraffic({ nodes, bucket, asOf, operator, workspace }: Props) {
  const { t, i18n } = useTranslation('settings');
  const [choice, select] = useState(() => (nodes.find(n => n.status === 'online') ?? nodes[0]).id);
  const node = nodes.find(n => n.id === choice) ?? nodes.find(n => n.status === 'online') ?? nodes[0];
  const query = useQuery({
    queryKey: ['dashboard', 'interfaces', operator, workspace, node.id, bucket, lastInterval(bucket, asOf)],
    queryFn: async ({ signal }) => {
      const until = asOf || Date.now();
      const { from, to } = interfaceWindow(bucket, until);
      const items = await fetchNodeInterfaces(node.id, { bucketType: bucket, from, to }, signal);
      return interfaceSeries(items, node.id, bucket, until);
    },
    gcTime: 0, retry: false, refetchInterval: 30_000,
  });
  const data = query.isSuccess ? query.data : null;
  return <div className="ov-traffic-side" data-system-traffic>
    <header>
      <h3>{t('dashboard.chart.systemTitle')}</h3>
      <select className="rv-field" aria-label={t('dashboard.chart.selectNode')} value={node.id}
        onChange={e => select(e.target.value)}>
        {nodes.map(n => <option key={n.id} value={n.id}>{n.name}</option>)}
      </select>
    </header>
    <p className="ov-scope">{t('dashboard.chart.systemScope')}
      {node.status === 'offline' && <> <span className="text-warning" role="status" data-interface-offline>
        {t('dashboard.chart.systemOffline')}
      </span></>}
    </p>
    {query.isError ? <div role="alert" className="rv-empty grow">
      <span>{t('dashboard.chart.systemError')}</span>
      <button type="button" className="rv-btn" onClick={() => void query.refetch()}>
        <RefreshCw size={14} aria-hidden />{t('dashboard.states.retry')}
      </button>
    </div> : !data ? <div className="rv-empty grow" role="status">{t('dashboard.states.loading')}</div>
      : !data.samples ? <p className="rv-empty grow" role="status" data-interface-empty>{t('dashboard.chart.noSystem')}</p> : <>
        <TrafficPlot group="system" points={data.slots} bucket={bucket} />
        <p className="ov-scope" data-coverage={data.partial ? 'partial' : 'full'}>
          {t('dashboard.chart.coverage', { samples: data.samples, total: data.slots.length,
            seconds: data.seconds.toLocaleString(i18n.language) })}
          {data.partial && <> · {t('dashboard.chart.partial')}</>}
        </p>
      </>}
    {data?.month && <p className="ov-scope" data-interface-month>
      {t('dashboard.chart.systemMonth', {
        rx: formatBytes(data.month.rx, i18n.language), tx: formatBytes(data.month.tx, i18n.language),
        seconds: data.month.seconds.toLocaleString(i18n.language),
      })}
    </p>}
  </div>;
}
