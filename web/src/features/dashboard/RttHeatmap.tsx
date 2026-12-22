import { Activity, ArrowRight, RefreshCw } from 'lucide-react';
import { Link, useLocation } from 'react-router';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useShellContext } from '@/app/shellContext';
import { LinkTrend } from './LinkTrend';
import { buildHeatmap, latencyIntensity, type DiagSegment } from './aggregate';

export interface RttHeatmapProps {
  segments: readonly DiagSegment[];
  nameById: ReadonlyMap<string, string>;
  refresh: () => void;
  loading: boolean;
  failed: boolean;
  updatedAt: number;
}

const metrics = ['latest', 'min_ms', 'avg_ms', 'p95_ms', 'max_ms', 'jitter_ms', 'loss_pct'] as const;
type Metric = typeof metrics[number];

function measurement(cell: DiagSegment, key: Metric) {
  if (key === 'latest') return cell.reachable ? cell.latencyMs : null;
  const series = cell.stats;
  if (!series) return null;
  if (key === 'loss_pct') return series.loss_pct;
  // The API uses zero for empty RTT aggregates. A timeout has no RTT.
  return series.history.some(sample => sample.latency_ms !== null) ? series[key] : null;
}

/** Only real directed observations create buttons. A missing edge stays blank. */
export function RttHeatmap({ segments, nameById, refresh, loading, failed, updatedAt }: RttHeatmapProps) {
  const { t, i18n } = useTranslation('settings', { keyPrefix: 'dashboard.heatmap' });
  const { t: common } = useTranslation('common');
  const { viewMode } = useShellContext();
  const { hash } = useLocation();
  const card = useRef<HTMLElement>(null);
  useEffect(() => {
    if (hash === '#node-latency') card.current?.focus();
  }, [hash]);
  const [metric, setMetric] = useState<Metric>('latest');
  const [pair, setPair] = useState<Pick<DiagSegment, 'fromNodeId' | 'toLabel'> | null>(null);
  const selected = pair && segments.find(row => row.fromNodeId === pair.fromNodeId && row.toLabel === pair.toLabel);
  const [page, setPage] = useState(0);
  const size = 32;
  const sources = useMemo(() => [...new Set(segments.map(s => s.fromNodeId))].sort(), [segments]);
  const last = Math.max(0, Math.ceil(sources.length / size) - 1);
  const index = Math.min(page, last);
  const model = useMemo(() => {
    const visible = new Set(sources.slice(index * size, (index + 1) * size));
    return buildHeatmap(segments.filter(s => visible.has(s.fromNodeId)));
  }, [segments, index, sources]);
  const title: Record<Metric, string> = {
    latest: t('latest'), min_ms: t('min'), avg_ms: t('avg'), p95_ms: 'P95',
    max_ms: t('max'), jitter_ms: t('jitter'), loss_pct: t('loss'),
  };
  const label = (id: string): string => nameById.get(id) ?? (id.length > 8 ? id.slice(0, 8) + '…' : id);
  const number = Intl.NumberFormat(i18n.language, { maximumFractionDigits: 2 });
  const clock = Intl.DateTimeFormat(i18n.language, { timeStyle: 'medium' });
  const displayCell = (cell: DiagSegment) => {
    const value = measurement(cell, metric);
    const loss = metric === 'loss_pct';
    const display = value === null ? '—' : number.format(value) + (loss ? '%' : ' ms');
    const lossLabel = t('packetLoss', { value: number.format(cell.packetLossPct) });
    const name = label(cell.fromNodeId) + ' → ' + label(cell.toLabel) + ' · ' + title[metric] + ' ' +
      (value === null ? t(metric === 'latest' ? 'unreachable' : 'noSample') : display) +
      (metric === 'latest' ? ' · ' + lossLabel : '');
    const tone = value === null
      ? metric === 'latest' ? 'color-mix(in srgb,var(--danger) 25%,var(--surface))' : 'var(--surface)'
      : loss ? 'color-mix(in srgb,var(--danger) ' + (value * .45) + '%,var(--surface))'
        : 'color-mix(in srgb,var(--primary) ' + (10 + latencyIntensity(value, true) * 32) + '%,var(--surface))';
    return (
      <button type="button" data-observed-pair="" onClick={() => setPair({ fromNodeId: cell.fromNodeId, toLabel: cell.toLabel })}
        aria-label={name} title={name} aria-pressed={selected === cell} style={{ backgroundColor: tone }}
        className="flex h-12 w-full min-w-20 flex-col items-center justify-center rounded-lg px-1 text-xs font-medium whitespace-nowrap tabular-nums aria-pressed:ring-2 aria-pressed:ring-primary">
        {display}
        {metric === 'latest' && <span className="text-[.68rem]">{lossLabel}</span>}
      </button>
    );
  };
  return (
    <section id="node-latency" ref={card} tabIndex={-1} className="rv-card min-w-0" aria-busy={loading}>
      <header className="rv-card-head flex-wrap gap-2">
        <h2 className="flex items-center gap-2"><Activity size={17} aria-hidden />{t('title')}</h2>
        <div className="flex flex-wrap items-center gap-3">
          <Link className="ov-link" to="/diag" state={{ viewMode }}>{t('diag')}<ArrowRight size={15} aria-hidden /></Link>
          <button className="rv-icon-btn" data-refresh-links="" type="button" disabled={loading}
            aria-label={common('actions.refresh')} title={common('actions.refresh')} onClick={refresh}>
            <RefreshCw size={16} className={loading ? 'motion-safe:animate-spin' : ''} aria-hidden />
          </button>
        </div>
      </header>
      {failed ? <p role="alert" className="px-4 pb-4 text-sm text-danger">{t('error')}</p> :
        !model.rows.length ? <p className="ov-clear" role="status">{loading ? common('app.loading') : t('empty')}</p> : <>
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs">
            <label className="flex items-center gap-2">{t('metric')}
              <select className="rv-field w-auto" data-link-metric="" value={metric} onChange={e => setMetric(e.target.value as Metric)}>
                {metrics.map(key => <option value={key} key={key}>{title[key]}</option>)}
              </select>
            </label>
            {updatedAt > 0 && <span className="text-muted-foreground">{t('updated', { time: clock.format(updatedAt) })}</span>}
            {last > 0 && <div className="flex items-center gap-3">
              <button type="button" className="rv-btn" disabled={!index} onClick={() => { setPage(index - 1); setPair(null); }}>←</button>
              <span>{index + 1} / {last + 1}</span>
              <button type="button" className="rv-btn" disabled={index === last} onClick={() => { setPage(index + 1); setPair(null); }}>→</button>
            </div>}
          </div>
          <p className="px-4 text-xs text-muted-foreground">{t('hint')}</p>
          <div className="m-4 max-h-80 overflow-auto">
            <table className="border-separate border-spacing-1 text-xs">
              <thead><tr>
                <th className="sticky top-0 left-0 z-20 bg-card p-1" aria-label={t('direction')}>↘</th>
                {model.cols.map(col => <th key={col} scope="col" className="sticky top-0 z-10 max-w-32 truncate bg-card p-1 font-medium"
                  title={label(col)}>{label(col)}</th>)}
              </tr></thead>
              <tbody>
                {model.rows.map((row, r) => (
                  <tr key={row}>
                    <th scope="row" className="sticky left-0 max-w-28 truncate bg-card p-1 text-left font-medium" title={label(row)}>{label(row)}</th>
                    {model.cells[r]!.map((cell, c) => (
                      <td key={model.cols[c]} className="p-0.5">
                        {cell ? displayCell(cell) :
                          <span className="flex h-9 items-center justify-center rounded bg-muted/40 text-muted-foreground" title={t('noSample')}>·</span>}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected && <p className="px-4 pb-3 text-sm wrap-anywhere" aria-live="polite">
            {t('latest')} · {selected.reachable ? t('detail', {
              from: label(selected.fromNodeId), to: label(selected.toLabel),
              latency: number.format(selected.latencyMs), loss: number.format(selected.packetLossPct),
            }) : t('unreachableDetail', { from: label(selected.fromNodeId), to: label(selected.toLabel) })}
            {' · '}{clock.format(new Date(selected.at))}
          </p>}
          {selected?.stats && <LinkTrend series={selected.stats} from={label(selected.fromNodeId)} to={label(selected.toLabel)} />}
        </>}
    </section>
  );
}
