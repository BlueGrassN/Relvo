import { useId, useMemo, useState, type PointerEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import type { BucketType, RouteRollupRow } from './aggregate';
import type { SetupTask } from './GettingStarted';
import type { TrafficChartProps } from './TrafficChart';
import './StudioTrend.css';

export interface StudioTrendProps extends TrafficChartProps {
  onboarding?: SetupTask;
  retryIngress?: () => void;
  routeRows: readonly RouteRollupRow[];
  /** Timestamp of the last successful read, shared with the dashboard query. */
  asOf: number;
}

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;
const ranges = {
  minute: { label: 'bucketMinute', span: day, step: 30 * minute, count: 49 },
  hour: { label: 'bucketHour', span: 7 * day, step: day, count: 7 },
  day: { label: 'bucketDay', span: 30 * day, step: day, count: 30 },
} as const;
const tracks = ['down', 'up'] as const;
type Track = typeof tracks[number];
const swatches = { down: 'var(--berry)', up: '#38cfc6' };

function scale(peak: number, rate: boolean) {
  const units = rate ? ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'] : ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let index = 0;
  while (index + 1 < units.length && peak >= 1000 ** (index + 1)) index++;
  const divisor = 1000 ** index;
  const target = (peak / divisor * 1.1 || 1) / 4;
  const base = 10 ** Math.floor(Math.log10(target));
  const tick = base * ([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(n => n * base >= target) ?? 10);
  return { unit: units[index], divisor, ceiling: tick * 4 };
}

/** Use the user-facing, ingress-only counters. A missing report is a gap.
 * Group minutes into half-hour averages and hours into seven rolling days.
 * For rates, count each reported minute once even with multiple routes. */
function traffic(rows: readonly RouteRollupRow[], bucket: BucketType, asOf: number) {
  const { count, step, span } = ranges[bucket];
  const rate = bucket === 'minute';
  const interval = bucket === 'hour' ? hour : step;
  const end = Math.floor(asOf / interval) * interval;
  const start = end - (count - 1) * step - (bucket === 'hour' ? 23 * hour : 0);
  const bins = Array.from({ length: count }, (_, i) => ({
    time: start + i * step, down: 0, up: 0, samples: new Set<number>(),
  }));
  for (const row of rows) {
    if (row.bucket_type !== bucket || !Number.isFinite(row.raw_in_bytes) || !Number.isFinite(row.raw_out_bytes)) continue;
    const time = Date.parse(row.bucket_start);
    if (time <= asOf - span || time > asOf) continue;
    const bin = bins[Math.floor((time - start) / step)];
    if (!bin) continue;
    bin.samples.add(time);
    bin.down += row.raw_out_bytes;
    bin.up += row.raw_in_bytes;
  }
  const last = bins.findLastIndex(bin => bin.samples.size > 0);
  if (last === -1) return null;
  let peak = 0;
  const values = bins.map(({ up, down, samples }) => {
    if (!samples.size) return null;
    const factor = rate ? 8 / (60 * samples.size) : 1;
    peak = Math.max(peak, up * factor, down * factor);
    return { up: up * factor, down: down * factor };
  });
  const { unit, divisor, ceiling } = scale(peak, rate);
  const points = values.map(value => value && ({ up: value.up / divisor, down: value.down / divisor }));
  const levels = (track: Track) => points.map(point => point && point[track] * 100 / ceiling);
  const paths = { down: curve(levels('down')), up: curve(levels('up')) };
  return { bins, points, last, paths, unit, ceiling };
}

// Keep the Studio spline's tangents. Only bound the control points to the
// chart range, and start a new stroke after each gap.
function curve(levels: (number | null)[]) {
  const width = 720 / (levels.length - 1);
  let stroke = '';
  let area = '';
  let run = '';
  let start = 0;
  for (const [i, value] of levels.entries()) {
    if (value === null) continue;
    const prev = levels[i - 1];
    if (prev == null) {
      start = i;
      run = `M${width * i} ${100 - value}`;
    } else {
      const clamp = (v: number) => Math.min(100, Math.max(0, v));
      const from = clamp(prev + (value - (levels[i - 2] ?? prev)) / 6);
      const to = clamp(value - ((levels[i + 1] ?? value) - prev) / 6);
      run += ` C${width * (i - 2 / 3)} ${100 - from} ${width * (i - 1 / 3)} ${100 - to} ${width * i} ${100 - value}`;
    }
    if (levels[i + 1] == null) {
      // A zero-length round cap shows a single isolated measurement.
      stroke += run + (start === i ? 'h0' : '');
      if (start !== i) area += run + ` V100 H${width * start} Z`;
    }
  }
  return { area, stroke };
}

function timeLabel(ms: number, clock: boolean) {
  const date = new Date(ms);
  return clock ? date.toISOString().slice(11, 16) : (date.getUTCMonth() + 1) + '/' + date.getUTCDate();
}

function Plot({ data, bucket }: { data: NonNullable<ReturnType<typeof traffic>>; bucket: BucketType }) {
  const { i18n, t } = useTranslation('settings');
  const id = useId();
  const [point, setPoint] = useState<number | null>(null);
  const [hidden, setHidden] = useState<Track | null>(null);
  const { points, bins, last, paths, unit, ceiling } = data;
  const labels = { down: t('dashboard.design.download'), up: t('dashboard.design.upload') };
  const visible = tracks.filter(track => track !== hidden);
  const max = points.length - 1;
  const active = point ?? last;
  const sample = points[active];
  const percent = active * 100 / max;
  const rate = bucket === 'minute';
  const tickCount = bucket === 'day' ? 6 : 7;
  const tick = (index: number) => timeLabel(bins[index].time + (bucket === 'hour' ? 23 * hour : 0), rate);
  const time = tick(active) + ' UTC';
  const measure = rate ? t('dashboard.design.halfHourRate')
    : bucket === 'hour' ? t('dashboard.design.trafficPerDay')
      : t('dashboard.design.dailyTraffic');
  const format = (track: Track) => {
    if (!sample) return '—';
    const value = sample[track];
    const text = value > 0 && value < 0.01 ? '<0.01' : value.toLocaleString(i18n.language, {
      minimumFractionDigits: rate ? 1 : 0, maximumFractionDigits: 2,
    });
    return text + ' ' + unit;
  };
  const inspect = (event: PointerEvent<HTMLDivElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    if (rect.width) setPoint(Math.min(max, Math.max(0, Math.round((event.clientX - rect.left) * max / rect.width))));
  };
  return <>
    <div className="st-legend" role="group" aria-label={t('dashboard.chart.series')}>
      {tracks.map(track => (
        <button key={track} type="button" aria-pressed={track !== hidden}
          onClick={() => setHidden(hidden === track ? null : track)}>
          <span>{labels[track]}</span>
        </button>
      ))}
      <small title={measure + ' · UTC'}>{t('dashboard.design.unit')} {unit}</small>
    </div>
    <div className="st-chart">
      {[4, 3, 2, 1, 0].map(step => (
        <div key={step} className="st-gridline" aria-hidden><span>{Number((ceiling * step / 4).toPrecision(4))}</span></div>
      ))}
      <div className="st-canvas" tabIndex={0} role="slider" aria-label={t('dashboard.design.inspectTraffic')}
        aria-valuemin={0} aria-valuemax={max} aria-valuenow={active}
        aria-valuetext={[time, ...visible.map(track => labels[track] + ' ' + format(track))].join(' ')}
        onPointerMove={inspect} onPointerDown={inspect}
        onPointerLeave={() => setPoint(null)} onBlur={() => setPoint(null)}
        onKeyDown={event => {
          if (event.key === 'Escape') return setPoint(null);
          const next: Record<string, number> = {
            ArrowLeft: active - 1, ArrowDown: active - 1, ArrowRight: active + 1, ArrowUp: active + 1, Home: 0, End: max,
          };
          if (!(event.key in next)) return;
          event.preventDefault();
          setPoint(Math.min(max, Math.max(0, next[event.key])));
        }}>
        <svg viewBox="0 0 720 100" preserveAspectRatio="none" aria-hidden>
          {visible.map(track => (
            <g key={track}>
              <defs>
                <linearGradient id={id + track} x2="0" y2="1">
                  <stop stopColor={swatches[track]} stopOpacity=".26" />
                  <stop offset="1" stopColor={swatches[track]} stopOpacity=".015" />
                </linearGradient>
              </defs>
              {paths[track].area && <path d={paths[track].area} fill={`url(#${id + track})`} />}
              <path d={paths[track].stroke} fill="none" stroke={swatches[track]} strokeWidth="2.8"
                strokeLinecap="round" vectorEffect="non-scaling-stroke" />
            </g>
          ))}
        </svg>
        {point !== null && (
          <div className="st-guide" style={{ left: percent + '%' }}>
            {sample && visible.map(track => (
              <i key={track} style={{ bottom: sample[track] * 100 / ceiling + '%', backgroundColor: swatches[track] }} />
            ))}
            <div className={'st-tip' + (percent > 55 ? ' flip' : '')}>
              <strong>{time}</strong>
              {visible.map(track => <span key={track}>{labels[track]}<bdi>{format(track)}</bdi></span>)}
            </div>
          </div>
        )}
      </div>
      <div className="st-dates" aria-hidden>
        {Array.from({ length: tickCount }, (_, i) => (
          <span key={i}>{tick(Math.round(i * max / (tickCount - 1)))}</span>
        ))}
      </div>
    </div>
  </>;
}

export function StudioTrend({
  bucket, routeRows, asOf, onBucketChange, loading, error, onRetry, footnote, admin, setup, ingressGroupId, onboarding, retryIngress,
}: StudioTrendProps) {
  const { t } = useTranslation('settings');
  const data = useMemo(() => traffic(routeRows, bucket, asOf), [routeRows, bucket, asOf]);
  const firstStep = onboarding === 'node' ? '/nodes?create=1' : onboarding === 'offline' ? '/nodes'
    : onboarding === 'route' ? '/routes?create=1' : '/nodes?tab=groups';
  const destination = !admin ? '/portal' : setup === 'node' || setup === 'offline' ? '/nodes'
    : setup === 'route' ? '/routes?create=1' : '/nodes?tab=groups';
  return (
    <section className="st-card st-trend">
      <header className="st-title">
        <h2>{t('dashboard.chart.title')}</h2>
        <div className="st-tabs" role="group" aria-label={t('dashboard.chart.range')}>
          {(Object.keys(ranges) as BucketType[]).map(key => (
            <button key={key} type="button" aria-pressed={bucket === key} onClick={() => onBucketChange(key)}>
              {t('dashboard.chart.' + ranges[key].label)}
            </button>
          ))}
        </div>
      </header>
      {error ? (
        <div className="st-trend-status" role="alert">
          {t('dashboard.states.error')}
          <button type="button" onClick={onRetry}>{t('dashboard.states.retry')}</button>
        </div>
      ) : loading ? (
        <div className="st-trend-status" role="status">{t('dashboard.states.loading')}</div>
      ) : onboarding ? (
        <div className="st-trend-status ov-welcome">
          <strong>{t('dashboard.setup.' + onboarding)}</strong>
          <p>{t('dashboard.setup.' + onboarding + 'Hint')}</p>
          {onboarding !== 'checking' && <Link to={firstStep} state={ingressGroupId ? { ingressGroupId, firstRule: true } : undefined}>
            {t('dashboard.setup.' + onboarding + 'Action')}
          </Link>}
          {onboarding === 'groupError' && <button onClick={retryIngress}>{t('dashboard.states.retry')}</button>}
          {onboarding === 'node' && <nav>
            <Link to="/import">{t('dashboard.setup.import')}</Link>
            <Link to="/backup?tab=restore">{t('dashboard.setup.backup')}</Link>
          </nav>}
        </div>
      ) : !data ? (
        <div className="st-trend-status">
          <strong>{t('dashboard.chart.empty')}</strong>
          <p>{t('dashboard.chart.' + (setup ?? 'waiting') + 'Hint')}</p>
          {setup && <Link to={destination} state={ingressGroupId ? { ingressGroupId, firstRule: true } : undefined}>
            {t('dashboard.chart.' + (setup === 'groupError' ? 'group' : setup))}
          </Link>}
        </div>
      ) : <Plot key={bucket} data={data} bucket={bucket} />}
      {footnote && <small className="st-trend-note" role="status">{footnote}</small>}
    </section>
  );
}
