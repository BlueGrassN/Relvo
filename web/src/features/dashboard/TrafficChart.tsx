import { ArrowRight, ChartSpline, CircleAlert, RefreshCw } from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { formatBytes, hasNicSeries, type BucketType, type ChartPoint } from './aggregate';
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
  setup?: 'node' | 'offline' | 'group' | 'groupError' | 'route' | 'portal';
  ingressGroupId?: string;
}

const windows = { minute: 'bucketMinute', hour: 'bucketHour', day: 'bucketDay' } as const;
const tracks = [
  { key: 'billed', color: 'var(--primary)' },
  { key: 'wire', color: 'var(--ov-teal)' },
  { key: 'nicCounted', color: 'var(--ov-violet)' },
] as const;
type Track = typeof tracks[number]['key'];

/** Use the exact server buckets, with gaps when the node and route grids differ. */
export function TrafficChart({
  points, bucket, onBucketChange, loading, error, onRetry, footnote, admin, setup, ingressGroupId,
}: TrafficChartProps) {
  const { t, i18n } = useTranslation('settings');
  const id = useId();
  const locale = i18n.language;
  const [hidden, setHidden] = useState<Track[]>([]);
  const active = tracks.filter(({ key }) =>
    (key !== 'nicCounted' || (admin && hasNicSeries(bucket))) && points.some((point) => point[key] !== null),
  );
  // A change in range can remove the only selected track. Restore the
  // available tracks in that case so a live graph never appears empty.
  const visible = active.every(({ key }) => hidden.includes(key)) ? [] : hidden;
  const toggle = (track: Track) => {
    if (visible.includes(track)) setHidden(visible.filter((key) => key !== track));
    else if (active.some(({ key }) => key !== track && !visible.includes(key))) setHidden([...visible, track]);
    else setHidden([]);
  };
  const destination = !admin ? '/portal' : setup === 'node' || setup === 'offline' ? '/nodes'
    : setup === 'route' ? '/routes' : '/nodes?tab=groups';
  const tick = new Intl.DateTimeFormat(locale, bucket === 'day'
    ? { month: 'short', day: 'numeric', timeZone: 'UTC' }
    : { day: bucket === 'hour' ? 'numeric' : undefined, month: bucket === 'hour' ? 'short' : undefined,
        hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: 'UTC' });
  const timestamp = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });
  const axis = { fontSize: 11, fill: 'var(--muted)' };

  return (
    <section className="rv-card ov-chart">
      <header className="rv-card-head border-b-0">
        <h2 className="flex items-center gap-2"><ChartSpline size={18} aria-hidden />{t('dashboard.chart.title')}</h2>
        <div className="ov-range" role="group" aria-label={t('dashboard.chart.range')}>
          {(Object.keys(windows) as BucketType[]).map((key) => (
            <button key={key} type="button" onClick={() => onBucketChange(key)} aria-pressed={bucket === key}>
              {t('dashboard.chart.' + windows[key])}
            </button>
          ))}
        </div>
      </header>
      {error ? (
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
      ) : points.length === 0 ? (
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
      ) : (
        <>
          <div className="ov-tracks" role="group" aria-label={t('dashboard.chart.series')}>
            {active.map(({ key, color }) => {
              const label = <><span className="size-2 rounded-full" style={{ background: color }} />{t('dashboard.chart.' + key)}</>;
              return active.length === 1
                ? <span key={key}>{label}</span>
                : <button key={key} type="button" aria-pressed={!visible.includes(key)} onClick={() => toggle(key)}>{label}</button>;
            })}
          </div>
          <div className="ov-plot" key={bucket}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={[...points]} accessibilityLayer aria-label={t('dashboard.chart.title')}
                margin={{ top: 10, right: 18, bottom: 5, left: 0 }}>
                <defs>
                  {active.map(({ key, color }) => (
                    <linearGradient key={key} id={id + key} x1="0" x2="0" y1="0" y2="1">
                      <stop offset="0" stopColor={color} stopOpacity=".23" />
                      <stop offset="1" stopColor={color} stopOpacity=".015" />
                    </linearGradient>
                  ))}
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="4 5" stroke="var(--border)" />
                <XAxis dataKey="bucket" tickFormatter={(value) => tick.format(new Date(value))}
                  tick={axis} tickMargin={9} minTickGap={24} axisLine={false} tickLine={false} />
                <YAxis tickFormatter={(value) => formatBytes(value, locale)} tick={axis} tickMargin={7}
                  width={75} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip
                  cursor={{ stroke: 'var(--muted)', strokeDasharray: '4 4' }}
                  contentStyle={{ borderRadius: 12, borderColor: 'var(--border)', background: 'var(--surface)',
                    boxShadow: 'var(--float-shadow)', fontSize: 12 }}
                  formatter={(value, name) => [formatBytes(Number(value), locale), String(name)]}
                  labelFormatter={(value) => timestamp.format(new Date(String(value))) + ' UTC'}
                  isAnimationActive={false}
                />
                {active.map(({ key, color }) => (
                  <Area key={key} type="monotone" dataKey={key} name={t('dashboard.chart.' + key)}
                    stroke={color} fill={`url(#${id + key})`} strokeWidth={2.4} fillOpacity={1}
                    hide={visible.includes(key)} connectNulls={false}
                    dot={{ fill: color, stroke: 'var(--surface)', strokeWidth: 1, r: points.length > 90 ? 1.3 : 3 }}
                    activeDot={{ r: 5, stroke: 'var(--surface)' }} isAnimationActive={false} />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </>
      )}
      <footer className="ov-chart-note">
        <p>{t('dashboard.chart.timezoneNote')} · {t('dashboard.chart.step.' + bucket)}</p>
        {admin && !hasNicSeries(bucket) && <p>{t('dashboard.chart.nicHourDayOnly')}</p>}
        {footnote && <p className="text-warning" role="status">{footnote}</p>}
      </footer>
    </section>
  );
}
