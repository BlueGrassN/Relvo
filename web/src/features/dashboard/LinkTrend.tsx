import { useTranslation } from 'react-i18next';
import { useState } from 'react';
import type { LinkHistory } from './diagSegments';

export function LinkTrend({ series, from, to }: { series: LinkHistory; from: string; to: string }) {
  const { t, i18n } = useTranslation('settings', { keyPrefix: 'dashboard.heatmap' });
  const [open, setOpen] = useState(false);
  const { history } = series;
  const format = Intl.NumberFormat(i18n.language, { maximumFractionDigits: 2 });
  const clock = Intl.DateTimeFormat(i18n.language, { timeStyle: 'medium' });
  const peak = Math.max(1, series.max_ms);
  const ms = (value:number) => format.format(value) + ' ms';
  const metrics = [
    [t('min'),series.min_ms], [t('avg'),series.avg_ms], ['P95',series.p95_ms],
    [t('max'),series.max_ms], [t('jitter'),series.jitter_ms],
  ] as const;
  const valid = history.some(item => item.latency_ms !== null);
  const step = 800 / history.length;
  return (
    <section className="space-y-3 border-t border-border p-4 text-xs" data-link-trend="">
      <div className="flex flex-wrap justify-between gap-2">
        <strong>{from} → {to} · {t('trend')}</strong>
        <span>{t('recent', { count: history.length })}</span>
      </div>
      <dl className="grid grid-cols-3 gap-2 sm:grid-cols-6">
        {metrics.map(([name, value]) => <div key={name}>
          <dt className="text-muted-foreground">{name}</dt>
          <dd className="tabular-nums">{valid ? ms(value) : '—'}</dd>
        </div>)}
        <div><dt className="text-muted-foreground">{t('loss')}</dt><dd>{format.format(series.loss_pct)}%</dd></div>
      </dl>
      <svg role="img" aria-label={t('chart')} viewBox="0 0 800 64" preserveAspectRatio="none" width="100%" height="64">
        {history.map((s, i) => {
          const height = s.latency_ms === null ? 0 : Math.max(1, 62 * s.latency_ms / peak);
          const center = step * (i + 0.5);
          const width = Math.min(28, step * 0.75);
          return <g key={i}>
            <title>{clock.format(s.at)} · {s.latency_ms === null ? t('unreachable') : ms(s.latency_ms)} · {t('packetLoss', { value:s.packet_loss_pct })}</title>
            <rect x={center - width / 2} y={64 - height} width={width} height={height} rx="1" fill="#3684e1" />
            {s.packet_loss_pct > 0 && <rect x={center - width / 2} y={0} width={width}
              height={Math.max(1, 64 * s.packet_loss_pct / 100)} fill="#e35959" opacity=".8" />}
          </g>;
        })}
      </svg>
      <p className="text-muted-foreground">{t('chart')}</p>
      <details onToggle={event => setOpen(event.currentTarget.open)}>
        <summary>{t('history')}</summary>
        {open && <div className="max-h-52 overflow-auto">
          <table className="w-full text-right tabular-nums">
            <thead><tr><th>{t('when')}</th><th>RTT</th><th>{t('sampleLoss')}</th></tr></thead>
            <tbody>{[...history].reverse().map((row, i) => <tr key={i}>
              <td>{clock.format(row.at)}</td>
              <td>{row.latency_ms === null ? t('unreachable') : ms(row.latency_ms)}</td>
              <td>{format.format(row.packet_loss_pct)}%</td>
            </tr>)}</tbody>
          </table>
        </div>}
      </details>
    </section>
  );
}
