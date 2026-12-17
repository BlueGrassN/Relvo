import { useTranslation } from 'react-i18next';
import { useMemo } from 'react';
import type { Skin } from '../../app/skins';
import type { AggregatedRollups, NodeRow, RouteRow } from './dashboardApi';
import type { DiagSegment } from './aggregate';
import type { DesignDashboardProps, DesignActions } from './designModel';
import { useLiveMetrics } from './liveMetrics';
import { monthlyTransfer } from './StudioSummary';
import { bandwidthSeries, nodeTotals } from './designData';
import { CoastDashboard } from './Coast';
import { OrbitDashboard } from './Orbit';
import { GridDashboard } from './Grid';
import { FluxDashboard } from './Flux';

const views = { coast: CoastDashboard, orbit: OrbitDashboard, grid: GridDashboard, flux: FluxDashboard };
interface Props extends Pick<DesignDashboardProps, 'period' | 'setPeriod' | 'asOf' | 'chartState' | 'nodeState' | 'routeState' | 'retry'> {
  actions: DesignActions & Pick<DesignDashboardProps, 'activities'>;
  skin: Exclude<Skin, 'studio'>;
  nodes: NodeRow[];
  routes: RouteRow[];
  daily?: AggregatedRollups;
  chart?: AggregatedRollups;
  segments: readonly DiagSegment[];
}

export default function DesignDashboard({ actions, skin, nodes, routes, daily, chart, segments, ...props }: Props) {
  const { t } = useTranslation('settings');
  const { asOf, period } = props;
  const { tcp, udp, history, gauges } = useLiveMetrics(nodes);
  const totals = useMemo(() => nodeTotals(daily?.nodeRows ?? [], chart?.nodeRows ?? [], segments, asOf),
    [daily, chart, segments, asOf]);
  const monthly = useMemo(() => monthlyTransfer(daily?.routeRows ?? [], asOf), [daily, asOf]);
  const rates = useMemo(() => skin === 'flux' ? [] : bandwidthSeries(chart?.routeRows ?? [], skin, period, asOf),
    [skin, chart, period, asOf]);
  const inventory = useMemo(() => nodes.map(n => ({
    ...n, city: actions.zh ? n.city : n.city_en || n.city, online: n.status === 'online',
    traffic: totals.traffic.get(n.id) ?? null, hourlyMbps: totals.hourly.get(n.id) ?? null,
    latency: totals.latency.get(n.id) ?? null, load: gauges.get(n.id)?.load ?? null, mbps: gauges.get(n.id)?.mbps ?? null,
  })), [nodes, actions.zh, totals, gauges]);
  const rules = useMemo(() => {
    const names = new Map(nodes.map(n => [n.id, n.name]));
    return routes.map(r => {
      const dest = r.targets?.[0];
      const host = dest?.host ?? '';
      const target = host.includes(':') && !host.startsWith('[') ? '[' + host + ']' : host;
      return {
        ...r, enabled: r.lifecycle_state === 'active', name: r.remark || ':' + r.listen_port_start,
        port: r.listen_port_start ?? 0, protocol: r.protocol?.toUpperCase().replace('_', '/') ?? '—',
        target: dest ? target + ':' + dest.port : '—',
        node: names.get(r.pinned_ingress_node_id ?? '') ?? t('dashboard.design.entryGroup'),
      };
    });
  }, [nodes, routes, t]);
  const View = views[skin];
  return <View {...actions} {...props} nodes={inventory} rules={rules} daily={daily?.routeRows ?? []}
    tcp={tcp} udp={udp} history={history} connections={tcp === null || udp === null ? null : tcp + udp}
    monthly={monthly} rates={rates} />;
}
