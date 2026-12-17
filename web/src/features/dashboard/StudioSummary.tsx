import { ArrowDownLeft, ArrowUpRight, Plus, Server, Waypoints } from 'lucide-react';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { useLiveMetrics } from './liveMetrics';
import Stack from '../../themes/studio/Stack';
import type { RouteRollupRow } from './aggregate';
import type { NodeRow } from './dashboardApi';

type DataState = 'pending' | 'ready' | 'error';

interface Props {
  rows: readonly RouteRollupRow[];
  asOf: number;
  traffic: DataState;
  nodes: readonly NodeRow[];
  nodeState: DataState;
  active: number;
  ingressGroupId?: string;
  routeState: DataState;
}

function amount(value: number) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let i = 0;
  while (value >= 1000 && i + 1 < units.length) {
    value /= 1000;
    i++;
  }
  return [value.toFixed(i === 0 || value >= 100 ? 0 : value >= 10 ? 1 : 2), units[i]];
}

export function monthlyTransfer(rows: Props['rows'], asOf: number) {
  const end = new Date(asOf);
  const start = Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), 1);
  let down = 0, up = 0, samples = 0;
  for (const row of rows) {
    const time = Date.parse(row.bucket_start);
    if (row.bucket_type !== 'day' || !(time >= start && time <= asOf)) continue;
    if (!Number.isFinite(row.raw_in_bytes) || !Number.isFinite(row.raw_out_bytes) ||
      row.raw_in_bytes < 0 || row.raw_out_bytes < 0) continue;
    up += row.raw_in_bytes;
    down += row.raw_out_bytes;
    samples++;
  }
  return samples ? { down, up } : null;
}

function Pulse({ history }: { history: number[] }) {
  if (history.length < 2) return <span className="st-pulse" />;
  const low = Math.min(...history);
  const range = Math.max(...history) - low;
  const y = history.map(n => range ? 35 - 31 * (n - low) / range : 23);
  const step = 219 / (history.length - 1);
  let curve = 'M0 ' + y[0];
  for (let i = 1; i < y.length; i++) {
    const from = y[i - 1] + (y[i] - (y[i - 2] ?? y[i - 1])) / 6;
    const to = y[i] - ((y[i + 1] ?? y[i]) - y[i - 1]) / 6;
    curve += ' C' + [step * (i - 2 / 3), from, step * (i - 1 / 3), to, step * i, y[i]].join(' ');
  }
  return <svg className="st-pulse" viewBox="0 0 220 48" preserveAspectRatio="none" aria-hidden>
    <defs><linearGradient id="st-apricot" x2="0" y2="1">
      <stop stopColor="#ff9959" stopOpacity=".37" />
      <stop offset="1" stopColor="#ff9959" stopOpacity=".015" />
    </linearGradient></defs>
    <path d={curve + ' V48 H0 Z'} fill="url(#st-apricot)" />
    <path d={curve} fill="none" stroke="#ff9458" strokeWidth="2.4" vectorEffect="non-scaling-stroke" strokeLinecap="round" />
  </svg>;
}

export function StudioSummary({ rows, asOf, traffic, nodes, nodeState, active, routeState, ingressGroupId }: Props) {
  const { t, i18n } = useTranslation('settings');
  const navigate = useNavigate();
  const { history } = useLiveMetrics(nodes);
  const count = nodeState === 'ready' ? history.at(-1) : undefined;
  const online = nodes.filter(node => node.status === 'online').length;
  const ratio = nodes.length ? online / nodes.length : 0;
  const blocks = Math.min(nodes.length, 18);
  const transfer = useMemo(() => traffic === 'ready' ? monthlyTransfer(rows, asOf) : null, [traffic, rows, asOf]);
  const [value, unit] = transfer ? amount(transfer.up + transfer.down) : [traffic === 'pending' ? '…' : '—', ''];
  const message = (state: DataState) => t('dashboard.states.' + (state === 'pending' ? 'loading' : state === 'error' ? 'error' : 'empty'));
  return <>
    <header className="st-heading">
      <h1>{t('dashboard.studio.title')}</h1>
      <div className="st-actions">
        <button type="button" className="st-secondary" onClick={() => void navigate('/nodes?create=1')}>
          <Server size={16} aria-hidden />{t('dashboard.studio.node')}
        </button>
        <button type="button" className="st-primary" onClick={() => void navigate('/routes?create=1', { state: ingressGroupId ? { ingressGroupId, firstRule: true } : undefined })}>
          <Plus size={18} aria-hidden />{t('dashboard.studio.rule')}
        </button>
      </div>
    </header>
    <div className="st-summary">
      <button type="button" className="st-card st-hero" title={t('dashboard.studio.monthHint')}
        onClick={() => void navigate('/dashboard?view=traffic')}>
        <Stack />
        <span className="st-label">{t('dashboard.studio.monthly')}<ArrowUpRight size={17} aria-hidden /></span>
        <span className="st-total">{value} <small>{unit}</small></span>
        {transfer ? <span className="st-volume">
          <span><ArrowDownLeft size={16} aria-hidden />{t('dashboard.studio.down')}<strong>{amount(transfer.down).join(' ')}</strong></span>
          <span><ArrowUpRight size={16} aria-hidden />{t('dashboard.studio.up')}<strong>{amount(transfer.up).join(' ')}</strong></span>
        </span> : <span className="st-status-note">{message(traffic)}</span>}
      </button>
      <button type="button" className="st-card st-stat st-health" onClick={() => void navigate('/nodes')}>
        <span className="st-label"><i><Server size={19} aria-hidden /></i>{t('dashboard.cards.nodesOnline')}</span>
        <span className="st-number" data-long={nodes.length >= 100 || undefined}>
          {nodeState === 'ready' ? <>{online}<small> / {nodes.length}</small></> : nodeState === 'pending' ? '…' : '—'}
        </span>
        <span className="st-blocks" aria-hidden>
          {nodeState === 'ready' && Array.from({ length: blocks }, (_, index) =>
            <i key={index} style={{ opacity: index < Math.round(ratio * blocks) ? 1 : .2 }} />)}
        </span>
        <span className="st-foot"><i data-offline={!online || undefined} />
          {nodeState !== 'ready' ? message(nodeState) : nodes.length ?
            t('dashboard.studio.availability', { percent: Math.round(ratio * 100) }) : t('dashboard.cards.noNodes')}
        </span>
      </button>
      <button type="button" className="st-card st-stat st-connect" onClick={() => void navigate('/routes')}>
        <span className="st-label"><i><Waypoints size={20} aria-hidden /></i>{t('dashboard.studio.connections')}</span>
        <span className="st-number" data-long={(count ?? 0) >= 100000 || undefined}>{count?.toLocaleString(i18n.language) ?? '—'}</span>
        {count == null ? <span className="st-foot">{nodeState === 'ready' ? t('dashboard.studio.waiting') : message(nodeState)}</span> : <Pulse history={history} />}
        <span className="st-foot">{routeState === 'ready' ? t('dashboard.studio.active', { count: active }) : message(routeState)}</span>
      </button>
    </div>
  </>;
}
