import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { formatBytes, type BucketType } from './aggregate';
import { series, type Sample, type SeriesGroup, type Track } from './trafficSeries';

const colors: Record<Track, string> = {
  billed: 'var(--primary)', wire: 'var(--ov-teal)',
  forwardRx: 'var(--ov-teal)', forwardTx: 'var(--ov-cyan)', nicCounted: 'var(--ov-violet)',
  interfaceRx: 'var(--ov-cyan)', interfaceTx: 'var(--ov-violet)',
};

type Props = { group: SeriesGroup; points: readonly Sample[]; bucket: BucketType };

export function TrafficPlot({ group, points, bucket }: Props) {
  const { t, i18n } = useTranslation('settings');
  const id = useId();
  const locale = i18n.language;
  const [hidden, setHidden] = useState<Track[]>([]);
  const active = series[group].filter(key => points.some(point => point[key] != null));
  const muted = active.every(key => hidden.includes(key)) ? [] : hidden;
  const toggle = (track: Track) => {
    if (muted.includes(track)) setHidden(muted.filter(key => key !== track));
    else if (active.some(key => key !== track && !muted.includes(key))) setHidden([...muted, track]);
    else setHidden([]);
  };
  const tick = new Intl.DateTimeFormat(locale, bucket === 'day'
    ? { month: 'short', day: 'numeric', timeZone: 'UTC' }
    : { day: bucket === 'hour' ? 'numeric' : undefined, month: bucket === 'hour' ? 'short' : undefined,
        hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: 'UTC' });
  const timestamp = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });
  const axis = { fontSize: 11, fill: 'var(--muted)' };
  return <>
    <div className="ov-tracks" role="group" aria-label={t('dashboard.chart.series')}>
      {active.map(key => {
        const total = points.reduce((sum, row) => sum + (row[key] ?? 0), 0);
        const label = <><span className="size-2 rounded-full" style={{ background: colors[key] }} />
          {t('dashboard.chart.' + key)} <strong>{formatBytes(total, locale)}</strong></>;
        return active.length === 1
          ? <span key={key}>{label}</span>
          : <button key={key} type="button" data-track={key} aria-pressed={!muted.includes(key)} onClick={() => toggle(key)}>{label}</button>;
      })}
    </div>
    <div className="ov-plot" key={bucket} data-plot={group}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={[...points]} accessibilityLayer aria-label={t('dashboard.chart.' + group + 'Title')}
          margin={{ top: 10, right: 18, bottom: 5, left: 0 }}>
          <defs>
            {active.map(key => (
              <linearGradient key={key} id={id + key} x1="0" x2="0" y1="0" y2="1">
                <stop offset="0" stopColor={colors[key]} stopOpacity=".21" />
                <stop offset="1" stopColor={colors[key]} stopOpacity=".01" />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid vertical={false} strokeDasharray="4 5" stroke="var(--border)" />
          <XAxis dataKey="bucket" tickFormatter={value => tick.format(new Date(value))}
            tick={axis} tickMargin={9} minTickGap={24} axisLine={false} tickLine={false} />
          <YAxis tickFormatter={value => formatBytes(value, locale)} tick={axis} tickMargin={7}
            width={75} axisLine={false} tickLine={false} allowDecimals={false} />
          <Tooltip
            cursor={{ stroke: 'var(--muted)', strokeDasharray: '4 4' }}
            contentStyle={{ borderRadius: 12, borderColor: 'var(--border)', background: 'var(--surface)',
              boxShadow: 'var(--float-shadow)', fontSize: 12 }}
            formatter={(value, name) => [formatBytes(Number(value), locale), String(name)]}
            labelFormatter={(value, payload) => {
              const seconds = payload[0]?.payload?.observed;
              const time = timestamp.format(new Date(String(value))) + ' UTC';
              return seconds ? time + ' · ' + t('dashboard.chart.seconds', { seconds }) : time;
            }}
            isAnimationActive={false}
          />
          {active.map(key => (
            <Area key={key} type="linear" dataKey={key} name={t('dashboard.chart.' + key)}
              stroke={colors[key]} fill={`url(#${id + key})`} strokeWidth={2.2} fillOpacity={1}
              hide={muted.includes(key)} connectNulls={false}
              dot={{ fill: colors[key], stroke: 'var(--surface)', strokeWidth: 1, r: points.length > 90 ? 1.5 : 3 }}
              activeDot={{ r: 5, stroke: 'var(--surface)' }} isAnimationActive={false} />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  </>;
}
