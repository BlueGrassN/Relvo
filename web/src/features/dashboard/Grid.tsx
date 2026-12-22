import { useSiteName } from '../../app/siteIdentity';
import { useTranslation } from 'react-i18next';
import {
  ArrowDownLeft, ArrowRight, ArrowUpRight, ChartNoAxesColumn, ChevronDown, LayoutGrid,
  Moon, Plus, Search, Settings, Sun, Waves,
} from 'lucide-react';
import { useEffect, useId, useMemo, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { Brand } from '../../components/shared/Brand';
import { navButtonProps, type DesignFrameProps, type DesignDashboardProps } from './designModel';
import './Grid.css';

const seq = (count: number) => Array.from({ length: count }, (_, i) => i);
const pad = (n: number) => String(n).padStart(2, '0');
const number = (n: number | null | undefined) => n == null ? '—' : n.toLocaleString('en-US');

function Clock() {
  const [date, setDate] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setDate(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return <time className="rg-clock" dateTime={date.toISOString()}>{date.toTimeString().slice(0, 8)}</time>;
}

export function GridFrame({ children, page, nav, go, open, dark, toggleTheme, zh, userName }: DesignFrameProps) {
  const siteName = useSiteName();
  const { t } = useTranslation('settings');
  const home = nav.find(([key]) => key === 'home') ?? nav[0];
  const settings = nav.find(([key]) => key === 'settings');
  const mode = dark ? t('dashboard.design.lightMode') : t('dashboard.design.darkMode');
  const themes = t('common:theme.choose');
  return (
    <div className="gridapp rv-shell" data-dark={dark}>
      <header className="rg-header">
        <div className="rg-wrap rg-menu">
          <button type="button" className="rg-brand" onClick={() => home && go(home[0])} aria-label={siteName}>
            <Brand compact inverse={dark} className="studio-mark" /><span className="rv-sitename">{siteName}</span>
          </button>
          <nav id="rv-sidebar" aria-label={t('common:nav.menu')} className="rg-nav">
            {nav.filter(([key]) => key !== 'settings').map(([key, label]) => (
              <button key={key} type="button" {...navButtonProps(key, label, zh)} onClick={() => go(key)}
                aria-current={page === key ? 'page' : undefined}>
                {label}
              </button>
            ))}
          </nav>
          <div className="rg-actions">
            <button type="button" onClick={() => open('gallery')} title={themes} aria-label={themes} aria-haspopup="dialog">
              <LayoutGrid size={17} aria-hidden /><span>{t('common:studio.themes')}</span>
            </button>
            <button type="button" onClick={() => open('search')} aria-label={t('common:actions.search')}
              aria-keyshortcuts="Control+k Meta+k" aria-haspopup="dialog"><Search size={19} aria-hidden /></button>
            <button type="button" onClick={toggleTheme} aria-label={mode} aria-pressed={dark}>
              {dark ? <Sun size={18} aria-hidden /> : <Moon size={18} aria-hidden />}
            </button>
            {settings && <button type="button" {...navButtonProps('settings', settings[1], zh)} onClick={() => go('settings')}
              aria-current={page === 'settings' ? 'page' : undefined}><Settings size={18} aria-hidden /></button>}
            <button type="button" className="rg-avatar" onClick={() => open('profile')} aria-haspopup="dialog"
              aria-label={t('dashboard.design.account')} title={userName}>
              {Array.from(userName.trim())[0]?.toUpperCase() || 'R'}
            </button>
          </div>
        </div>
      </header>
      <main className="rg-wrap rv-content">{children}</main>
    </div>
  );
}

const ranges = {
  '1H': { minutes: 60, step: 1 }, '6H': { minutes: 360, step: 2 },
  '24H': { minutes: 1440, step: 6 }, '7D': { minutes: 10080, step: 60 },
};
type Period = keyof typeof ranges;
type Reading = { time: number; ratio: number; value: number };
const width = 1000;
const height = 250;

function tick(ms: number, date: boolean) {
  const value = new Date(ms);
  return date ? pad(value.getMonth() + 1) + '/' + pad(value.getDate())
    : pad(value.getHours()) + ':' + pad(value.getMinutes());
}

// The outside edge is the measured series. Warp only the decorative inner
// contours, and never let a contour connect separate runs of reports.
function contours(readings: Reading[], maximum: number, interval: number) {
  const runs: Reading[][] = [];
  for (const reading of readings) {
    const last = runs.at(-1);
    if (last && reading.time - last[last.length - 1].time <= interval * 1.5) last.push(reading);
    else runs.push([reading]);
  }
  return seq(48).map(layer => {
    const z = layer / 48;
    const scale = height * (1 - z) ** 1.12 / maximum;
    let path = '';
    for (const run of runs) {
      const start = run[0].ratio;
      const span = run[run.length - 1].ratio - start;
      if (!span && layer) continue;
      for (const [index, point] of run.entries()) {
        const x = span ? (point.ratio - start) / span : 0;
        const shift = Math.sin(x * Math.PI) * Math.sin(11 * x + 5 * z) * .048 * z;
        path += (index ? 'L' : 'M') + ((point.ratio - shift * span) * width).toFixed(1)
          + ' ' + (height - scale * point.value).toFixed(1);
      }
      if (!span) path += 'h0';
    }
    return path;
  });
}

// Collapse dense time buckets into at most 80 bars. Keep each maximum's
// timestamp for the tooltip and leave unmeasured slots empty.
function barsFor(readings: Reading[], slots: number) {
  const bins = new Map<number, Reading>();
  for (const reading of readings) {
    const slot = Math.min(slots - 1, Math.floor(reading.ratio * slots));
    const previous = bins.get(slot);
    if (!previous || reading.value > previous.value) bins.set(slot, { ...reading, ratio: (slot + .5) / slots });
  }
  return [...bins.values()];
}

function bandwidth(rows: DesignDashboardProps['rates'], period: Period, asOf: number) {
  const { minutes, step } = ranges[period];
  const duration = minutes * 60_000;
  const interval = step * 60_000;
  const start = asOf - duration;
  // A first bucket can start just outside the range and still contain
  // measured minutes from the beginning of the selected window.
  const valid = rows.filter(({ time, down, up }) => time + interval > start && time <= asOf
    && Number.isFinite(down + up) && down >= 0 && up >= 0);
  const current = valid.at(-1);
  if (!current) return null;
  const peak = valid.reduce((max, row) => Math.max(max, row.down + row.up), 0);
  const [divisor, unit] = peak >= 1e6 ? [1e6, 'Tbps'] : peak >= 1e3 ? [1e3, 'Gbps']
    : peak > 0 && peak < .001 ? [1e-6, 'bps']
    : peak > 0 && peak < 1 ? [1e-3, 'Kbps'] : [1, 'Mbps'];
  const target = (peak / divisor || 1) * 1.06;
  const base = 10 ** Math.floor(Math.log10(target));
  const maximum = base * ([1, 1.2, 1.6, 2, 2.4, 3, 4, 5, 6, 8, 10].find(n => n * base >= target) ?? 10);
  const readings = valid.map(({ time, down, up }) => ({
    time, ratio: Math.max(0, (time - start) / duration), value: (down + up) / divisor,
  }));
  return {
    start, duration, interval, readings, unit, maximum,
    inbound: current.up / divisor, outbound: current.down / divisor, latest: current.time,
    slots: Math.min(80, minutes / step),
  };
}
type Bandwidth = NonNullable<ReturnType<typeof bandwidth>>;

function rate(value: number) {
  return value > 0 && value < .01 ? '<0.01' : value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2);
}

function Chart({ model, bars, period }: { model: Bandwidth; bars: boolean; period: Period }) {
  const { t } = useTranslation('settings');
  const [cursor, setCursor] = useState<number | null>(null);
  const { start, duration, interval, maximum, unit, slots } = model;
  const decimals = maximum >= 100 ? 0 : Math.max(1, Math.ceil(-Math.log10(maximum / 4)) + 1);
  const intervals = period === '7D' ? 7 : 6;
  const readings = useMemo(() => bars ? barsFor(model.readings, slots) : model.readings, [bars, model.readings, slots]);
  const peak = readings.reduce((best, point, index) => point.value > readings[best].value ? index : best, 0);
  const last = readings.length - 1;
  const pointer = Math.min(last, cursor ?? peak);
  const { ratio, value, time } = readings[pointer];
  const when = (period === '7D' ? tick(time, true) + ' ' : '') + tick(time, false);
  const readout = when + ' / ' + rate(value) + ' ' + unit;
  const paths = useMemo(() => {
    if (bars) return readings.map(point => {
      const h = point.value * height / maximum;
      return <rect key={point.time} x={(point.ratio - .4 / slots) * width} y={height - h}
        width={.8 * width / slots} height={h} fill="currentColor" />;
    });
    return contours(readings, maximum, interval).map((d, i) => d && (
      <path key={i} d={d} fill="none" stroke="currentColor" strokeWidth={i ? 1.15 : 2}
        strokeLinecap="round" vectorEffect="non-scaling-stroke" />
    ));
  }, [bars, readings, maximum, interval, slots]);

  const track = (event: PointerEvent<HTMLDivElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    const x = (event.clientX - box.left) / box.width;
    setCursor(readings.reduce((best, point, index) =>
      Math.abs(point.ratio - x) < Math.abs(readings[best].ratio - x) ? index : best, 0));
  };
  const step = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Escape') return setCursor(null);
    const actions: Record<string, number> = {
      ArrowLeft: pointer - 1, ArrowRight: pointer + 1, ArrowUp: pointer + 1, ArrowDown: pointer - 1, Home: 0, End: last,
    };
    if (!Object.hasOwn(actions, event.key)) return;
    event.preventDefault();
    setCursor(Math.max(0, Math.min(last, actions[event.key])));
  };
  return <div className="rg-plot-area">
    <div className="rg-axis" aria-hidden>
      {[4, 3, 2, 1, 0].map(n => (
        <span key={n}>{(maximum * n / 4).toFixed(decimals)}</span>
      ))}
    </div>
    <div className="rg-plot" tabIndex={0} role="slider" aria-label={t('dashboard.design.bandwidthHistory')}
      aria-valuetext={readout} aria-valuemin={0} aria-valuemax={last} aria-valuenow={pointer}
      onPointerMove={track} onPointerDown={track} onPointerLeave={() => setCursor(null)}
      onKeyDown={step} onBlur={() => setCursor(null)}>
      {seq(5).map(i => <i className="rg-grid-y" key={i} style={{ top: i * 25 + '%' }} />)}
      {seq(intervals + 1).map(i => <i className="rg-grid-x" key={i} style={{ left: i * 100 / intervals + '%' }} />)}
      <svg viewBox="0 0 1000 250" preserveAspectRatio="none" aria-hidden>{paths}</svg>
      <div className="rg-pointer" style={{ left: ratio * 100 + '%', height: value * 100 / maximum + '%' }}>
        <span className={'rg-value' + (ratio > .5 ? ' rg-shift' : '')}>
          {cursor === null ? (t('dashboard.design.peak') + '  ') + rate(value) + ' ' + unit : readout}
        </span>
      </div>
      <div className="rg-time" aria-hidden>
        {seq(intervals + 1).map(i => <span key={i} style={{ left: i * 100 / intervals + '%' }}>
          {i === intervals ? t('dashboard.design.now') : tick(start + duration * i / intervals, period === '7D')}
        </span>)}
      </div>
    </div>
  </div>;
}

function BandwidthPanel({ rates, period, setPeriod, chartState, asOf, retry, zh }: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const [bars, setBars] = useState(false);
  const model = useMemo(() => chartState === 'ready' ? bandwidth(rates, period, asOf) : null,
    [rates, period, asOf, chartState]);
  const pending = chartState === 'pending';
  const error = chartState === 'error';
  const unit = model?.unit ?? '';
  const stale = model && asOf - model.latest > model.interval;
  const total = model ? rate(model.inbound + model.outbound) : pending ? '…' : '—';
  const toggle = bars ? t('dashboard.design.showWaveform') : t('dashboard.design.showBars');
  return <section className="rg-band" aria-busy={pending}>
    <div className="rg-read" title={model ? new Date(model.latest).toLocaleString(zh ? 'zh-CN' : 'en') : undefined}>
      <h2><span className="rg-signal" aria-hidden />
        {stale ? t('dashboard.design.latestBandwidth') : t('dashboard.design.liveBandwidth')}
      </h2>
      <div className={total.length > 4 ? 'rg-rate rg-long' : 'rg-rate'}>{total}<small>{unit}</small></div>
      <div className="rg-subtotals">
        <div><ArrowDownLeft size={20} aria-hidden />{t('dashboard.design.inbound')}
          <strong>{model ? rate(model.inbound) : '—'}</strong><span>{unit}</span></div>
        <div><ArrowUpRight size={20} aria-hidden />{t('dashboard.design.outbound')}
          <strong>{model ? rate(model.outbound) : '—'}</strong><span>{unit}</span></div>
      </div>
    </div>
    <div className="rg-chart">
      <div className="rg-controls">
        <div className="rg-legend">{t('dashboard.design.bandwidthTag')}{unit && <> <span>/</span> {unit}</>}</div>
        <div className="rg-ranges" role="group" aria-label={t('dashboard.design.timeRange')}>
          {(Object.keys(ranges) as Period[]).map(key => <button key={key} type="button"
            aria-pressed={key === period} onClick={() => setPeriod(key)}>{key}</button>)}
        </div>
        <button type="button" className="rg-type" aria-label={toggle} title={toggle} onClick={() => setBars(!bars)}>
          {bars ? <Waves size={17} aria-hidden /> : <ChartNoAxesColumn size={17} aria-hidden />}
        </button>
      </div>
      {model ? <Chart key={period + bars} model={model} bars={bars} period={period} /> :
        <div className="rg-plot-area rg-empty" role={error ? 'alert' : 'status'}>
          {error ? <>{t('dashboard.design.unableToLoadBandwidth')}
            <button type="button" onClick={retry}>{t('dashboard.states.retry')}</button></>
            : pending ? t('common:app.loading') : t('dashboard.design.noTrafficThisPeriod')}
        </div>}
    </div>
  </section>;
}

type Metric = 'nodes' | 'rules' | 'sessions' | 'traffic';

function Glyph({ type }: { type: Metric }) {
  return (
    <svg className="rg-glyph" viewBox="0 0 72 72" aria-hidden="true">
      {type === 'nodes' &&
        seq(16).map((i) => (
          <circle
            key={i}
            cx={12 + (i % 4) * 16}
            cy={12 + Math.floor(i / 4) * 16}
            r={6}
            fill={i === 3 ? 'var(--accent)' : 'currentColor'}
          />
        ))}
      {type === 'rules' &&
        seq(5).map((i) => (
          <path
            key={i}
            fill={i === 0 ? 'var(--accent)' : 'currentColor'}
            d={'M5 ' + (15 + i * 11) + 'l31 -11 31 11 -31 11Z'}
            stroke="var(--surface)"
            strokeWidth="2.5"
          />
        ))}
      {type === 'sessions' &&
        seq(24).map((i) => (
          <path
            key={i}
            d="M36 3V23"
            stroke={i < 4 ? 'var(--accent)' : 'currentColor'}
            strokeWidth={4}
            transform={'rotate(' + i * 15 + ' 36 36)'}
          />
        ))}
      {type === 'traffic' &&
        [8, 14, 22, 19, 31, 23, 15, 18, 10].map((v, i) => (
          <path
            key={i}
            d={'M' + (8 + 7 * i) + ' ' + (36 - v) + 'v' + v * 2}
            stroke={i === 4 ? 'var(--accent)' : 'currentColor'}
            strokeWidth={4.6}
          />
        ))}
    </svg>
  );
}

function bytes(total: number | null) {
  if (total == null) return { value: '—', unit: '' };
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let n = total;
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return { value: n.toFixed(i === 0 || n >= 100 ? 0 : n >= 10 ? 1 : 2), unit: ' ' + units[i] };
}

function allowed(props: DesignDashboardProps, key: string) {
  return props.admin && props.nav.some(([page]) => page === key);
}

function Metrics(props: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const { nodes, rules, go, nodeState, routeState, monthly, connections, tcp, udp } = props;
  const [showSessions, setShowSessions] = useState(false);
  const id = useId();
  const count = (state: DesignDashboardProps['nodeState'], active: number, total: number) =>
    state === 'ready' ? { value: number(active), unit: ' / ' + number(total) }
      : { value: state === 'pending' ? '…' : '—', unit: '' };
  const measures: { key: Metric; label: string; value: string; unit: string }[] = [
    { key: 'nodes', label: t('dashboard.cards.nodesOnline'),
      ...count(nodeState, nodes.filter(node => node.online).length, nodes.length) },
    { key: 'rules', label: t('dashboard.design.activeRules'),
      ...count(routeState, rules.filter(rule => rule.enabled).length, rules.length) },
    { key: 'sessions', label: t('dashboard.studio.connections'), value: number(connections), unit: '' },
    { key: 'traffic', label: t('dashboard.design.thisMonth'), ...bytes(monthly && monthly.up + monthly.down) },
  ];
  const ratio = tcp != null && udp != null && tcp + udp ? 100 * tcp / (tcp + udp) + '%' : null;
  return <>
    <section className="rg-stats" aria-label={t('dashboard.design.networkMetrics')}>
      {measures.map(({ key, label, value, unit }) => {
        const sessions = key === 'sessions';
        const active = sessions || allowed(props, key);
        return <button type="button" key={key} className="rg-stat" disabled={!active}
          aria-expanded={sessions ? showSessions : undefined} aria-controls={sessions && showSessions ? id : undefined}
          onClick={() => sessions ? setShowSessions(!showSessions) : go(key)}>
          <span>{label}
            {sessions ? <ChevronDown size={15} aria-hidden /> : active && <ArrowUpRight size={15} aria-hidden />}
          </span>
          <strong className={value.length + unit.length / 2 > 6 ? 'rg-long' : undefined} title={value + unit}>
            {value}<small>{unit}</small>
          </strong>
          <Glyph type={key} />
        </button>;
      })}
    </section>
    {showSessions && <section className="rg-sessions" id={id}>
      <strong>{t('dashboard.design.connectionsByProtocol')}</strong>
      {tcp == null && udp == null ? t('dashboard.design.protocolBreakdownUnavailable') :
        <><span>TCP　{number(tcp)}</span>
          <i aria-hidden style={{ background: ratio
            ? 'linear-gradient(to right, var(--ink) ' + ratio + ', var(--accent) ' + ratio + ')' : 'var(--line)' }} />
          <span>UDP　{number(udp)}</span></>}
    </section>}
  </>;
}

function Nodes(props: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const { nodes, nodeState, go, open, retry, zh } = props;
  const active = allowed(props, 'nodes');
  const labels: Record<string, string> = {
    online: t('common:status.online'), offline: t('common:status.offline'),
    pending: t('dashboard.design.pending'), paused_quota: t('dashboard.design.overLimit'), drain: t('dashboard.design.draining'),
  };
  const columns = [t('dashboard.design.node'), t('dashboard.design.region'), t('dashboard.design.status'), t('dashboard.design.latency'), t('dashboard.design.load'), t('dashboard.design.thisMonth')];
  return <section className="rg-nodes" aria-busy={nodeState === 'pending'}>
    <div className="rg-sect-title">
      <h2>{t('dashboard.design.nodeStatus')}</h2>
      {zh && <span aria-hidden>{t('dashboard.design.nodeStatusTag')}</span>}
      {active && <button type="button" onClick={() => go('nodes')}>
        {t('dashboard.design.allNodes')} <ArrowRight size={16} aria-hidden />
      </button>}
    </div>
    {nodeState === 'ready' && nodes.length > 0 ? <>
      <div className="rg-row rg-head">{columns.map(label => <span key={label}>{label}</span>)}</div>
      {nodes.slice(0, 5).map((node, index) => {
        const traffic = bytes(node.traffic);
        const region = node.city || node.country_code;
        return <button type="button" key={node.id} disabled={!active} className="rg-row" onClick={() => open('node', node)}>
          <span><small>{pad(index + 1)}</small><b title={node.name}>{node.name}</b></span>
          <span title={region}>{region || '—'}</span>
          <span><i className={node.online ? 'rg-up' : ''} />{labels[node.status] || node.status}</span>
          <span>{node.latency == null ? '—' : Math.round(node.latency) + ' ms'}</span>
          <span>{node.load == null ? '—' : <>
            <i className="rg-gauge" aria-hidden><i style={{ width: Math.min(100, node.load) + '%' }} /></i>
            {Math.round(node.load)}%
          </>}</span>
          <span>{traffic.value}{traffic.unit}</span>
          {active && <ArrowUpRight size={16} aria-hidden />}
        </button>;
      })}
    </> : <div className="rg-empty" role={nodeState === 'error' ? 'alert' : 'status'}>
      {nodeState === 'error' ? <>{t('dashboard.design.unableToLoadNodes')}
        <button type="button" onClick={retry}>{t('dashboard.states.retry')}</button></>
        : nodeState === 'pending' ? t('common:app.loading')
        : <>{t('dashboard.cards.noNodes')}
          {active && <button type="button" onClick={() => open('addNode')}>
            {t('dashboard.design.addYourFirstNode')}
          </button>}</>}
    </div>}
  </section>;
}

export function GridDashboard(props: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const { open, connected } = props;
  const add = props.nodeState === 'ready' && !props.nodes.length && allowed(props, 'nodes');
  return <div className="rg-dashboard">
    <div className="rg-heading">
      <h1>{t('dashboard.title')}</h1>
      <span className="rg-state" data-connected={connected}>
        <i />{connected ? t('dashboard.design.live') : t('dashboard.design.polling')}
      </span>
      <Clock />
      {(add || allowed(props, 'rules')) && <button type="button" onClick={() => open(add ? 'addNode' : 'create')}>
        <Plus size={18} aria-hidden />
        {add ? t('dashboard.studio.node') : t('dashboard.studio.rule')}
      </button>}
    </div>
    <BandwidthPanel {...props} />
    <Metrics {...props} />
    <Nodes {...props} />
  </div>;
}
