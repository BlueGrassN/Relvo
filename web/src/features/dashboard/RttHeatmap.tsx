import { Activity, ArrowRight } from 'lucide-react';
import { Link } from 'react-router';
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useShellContext } from '@/app/shellContext';
import { buildHeatmap, latencyIntensity, type DiagSegment } from './aggregate';

export interface RttHeatmapProps {
  /** Segments accumulated in-session from `diag.progress` events. */
  segments: readonly DiagSegment[];
  /** Node id → display name (fallback: short id). */
  nameById: ReadonlyMap<string, string>;
}

/**
 * Node↔node RTT heatmap fed exclusively by diagnostic segment
 * results received over PanelEvents in this session (no RTT-matrix
 * endpoint is landed; see `aggregate.ts::parseDiagSegments` for the
 * known forwarder gap). Empty state is explicit — matrix cells are
 * never fabricated, and unreachable pairs render as unreachable
 * rather than a fake latency.
 */
export function RttHeatmap({ segments, nameById }: RttHeatmapProps) {
  const { t } = useTranslation('settings');
  const { viewMode } = useShellContext();
  const { t: tCommon } = useTranslation('common');
  const [selected, setSelected] = useState<DiagSegment | null>(null);
  const model = useMemo(() => buildHeatmap(segments), [segments]);

  const label = (id: string): string => nameById.get(id) ?? shortId(id);

  return (
    <section className="rv-card">
      <header className="rv-card-head">
        <h2 className="flex items-center gap-2"><Activity size={17} aria-hidden />{t('dashboard.heatmap.title')}</h2>
        <Link className="ov-link" to="/diag" state={{ viewMode }}>
          {t('dashboard.heatmap.diag')}<ArrowRight size={15} aria-hidden />
        </Link>
      </header>
      {model.rows.length === 0 ? (
        <p className="ov-clear">{t('dashboard.heatmap.empty')}</p>
      ) : (
        <div className="max-h-80 overflow-auto p-5">
          <p className="mb-3 text-xs text-muted-foreground">{t('dashboard.heatmap.hint')}</p>
          <table className="border-collapse text-xs">
            <thead>
              <tr>
                <th className="p-1" aria-label={tCommon('table.empty')} />
                {model.cols.map((col) => (
                  <th key={col} className="max-w-24 truncate p-1 font-medium" title={label(col)}>
                    {label(col)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {model.rows.map((row, r) => (
                <tr key={row}>
                  <th className="max-w-24 truncate p-1 text-left font-medium" title={label(row)}>
                    {label(row)}
                  </th>
                  {model.cells[r]!.map((cell, c) => (
                    <td key={model.cols[c]} className="p-0.5">
                      {cell ? (
                        <button
                          type="button"
                          onClick={() => setSelected(cell)}
                          aria-pressed={selected === cell}
                          title={
                            cell.reachable
                              ? t('dashboard.heatmap.latencyMs', { value: cell.latencyMs })
                              : t('dashboard.heatmap.unreachable')
                          }
                          className="flex h-9 w-14 items-center justify-center rounded-lg text-xs font-medium aria-pressed:ring-2 aria-pressed:ring-primary"
                          style={{
                            backgroundColor: cell.reachable
                              ? `color-mix(in srgb, var(--primary) ${10 + latencyIntensity(cell.latencyMs, true) * 32}%, var(--surface))`
                              : 'color-mix(in srgb,var(--danger) 25%,var(--surface))',
                          }}
                        >
                          {cell.reachable ? `${Math.round(cell.latencyMs)}ms` : '—'}
                        </button>
                      ) : (
                        <span className="flex h-9 w-14 items-center justify-center rounded bg-muted/40 text-muted-foreground">
                          ·
                        </span>
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {selected ? (
            <p className="mt-3 text-sm" aria-live="polite">
              {selected.reachable
                ? t('dashboard.heatmap.detail', {
                    from: label(selected.fromNodeId),
                    to: label(selected.toLabel),
                    latency: selected.latencyMs,
                    loss: selected.packetLossPct,
                  })
                : t('dashboard.heatmap.unreachableDetail', {
                    from: label(selected.fromNodeId),
                    to: label(selected.toLabel),
                  })}
              {' · '}
              <span className="text-muted-foreground">
                {new Intl.DateTimeFormat(undefined, {
                  dateStyle: 'short',
                  timeStyle: 'medium',
                }).format(new Date(selected.at))}
              </span>
            </p>
          ) : null}
        </div>
      )}
    </section>
  );
}

function shortId(id: string): string {
  return id.length > 8 ? `${id.slice(0, 8)}…` : id;
}
