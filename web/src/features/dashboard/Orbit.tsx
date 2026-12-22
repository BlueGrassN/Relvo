import { useSiteName } from '../../app/siteIdentity';
import { useTranslation } from 'react-i18next';
import {
  Activity, ArrowLeftRight, ArrowRight, ChartNoAxesCombined, ChevronDown, FileClock, Layers3,
  LayoutGrid, Menu, Moon, Network, Plus, RadioTower, Search, Server, Sun, Waypoints, X, type LucideIcon,
} from 'lucide-react';
import { useEffect, useId, useMemo, useRef, useState, type PointerEvent } from 'react';
import { Brand } from '../../components/shared/Brand';
import { navButtonProps, type DesignDashboardProps, type DesignFrameProps, type DesignPeriod } from './designModel';
import { OrbitGlobe } from './OrbitGlobe';
import '../../themes/orbit/styles.css';
import './Orbit.css';

const orbitIcons: Record<string, LucideIcon> = {
  home: LayoutGrid, rules: Waypoints, traffic: ChartNoAxesCombined, events: FileClock,
};

function Header({ page, go, nav, open, toggleTheme, dark, zh, userName }: DesignFrameProps) {
  const siteName = useSiteName();
  const { t } = useTranslation('settings');
  const [expanded, setExpanded] = useState(false);
  const header = useRef<HTMLElement>(null);
  const menu = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!expanded) return;
    const dismiss = (event: Event) => {
      if (event.target instanceof Node && !header.current?.contains(event.target)) setExpanded(false);
    };
    const wide = window.matchMedia('(min-width: 811px)');
    const resized = () => setExpanded(false);
    document.addEventListener('pointerdown', dismiss);
    document.addEventListener('focusin', dismiss);
    wide.addEventListener('change', resized);
    return () => {
      document.removeEventListener('pointerdown', dismiss);
      document.removeEventListener('focusin', dismiss);
      wide.removeEventListener('change', resized);
    };
  }, [expanded]);
  const visit = (key: string) => {
    setExpanded(false);
    go(key);
  };
  const icon = (label: string, Icon: LucideIcon, action: () => void, pressed?: boolean) => (
    <button type="button" className="orbit-icon" aria-label={label} title={label} aria-pressed={pressed}
      onClick={() => { setExpanded(false); action(); }}>
      <Icon size={19} aria-hidden />
    </button>
  );
  const menuLabel = t(expanded ? 'common:nav.closeMenu' : 'common:nav.openMenu');
  return (
    <header ref={header} className="orbit-header" onKeyDown={event => {
      if (expanded && event.key === 'Escape') {
        setExpanded(false);
        menu.current?.focus();
      }
    }}>
      <div className="orbit-boundary">
        <button type="button" className="orbit-logo" aria-label={t('dashboard.design.relvoOverview')}
          onClick={() => visit('home')}>
          <Brand compact inverse={dark} className="studio-mark" /><span className="rv-sitename">{siteName}</span>
        </button>
        <nav aria-label={t('common:nav.menu')} className={expanded ? 'is-open' : undefined} id="rv-sidebar">
          {nav.map(([key, name, defaultIcon]) => {
            const Icon = orbitIcons[key] ?? defaultIcon;
            return (
              <button type="button" key={key} {...navButtonProps(key, name, zh)} onClick={() => visit(key)}
                aria-current={page === key ? 'page' : undefined}>
                <Icon size={17} aria-hidden />{name}
              </button>
            );
          })}
        </nav>
        <div className="orbit-tools">
          {icon(t('common:theme.choose'), Layers3, () => open('gallery'))}
          {icon(t('common:actions.search'), Search, () => open('search'))}
          {icon(t(dark ? 'dashboard.design.lightMode' : 'dashboard.design.darkMode'), dark ? Sun : Moon, toggleTheme, dark)}
          <span className="orbit-divider" />
          <button type="button" className="orbit-profile" aria-label={t('dashboard.design.account')}
            aria-haspopup="dialog" title={userName} onClick={() => { setExpanded(false); open('profile'); }}>
            <span>{Array.from(userName.trim())[0]?.toUpperCase() || 'R'}</span><ChevronDown size={14} aria-hidden />
          </button>
          <button type="button" ref={menu} aria-label={menuLabel} aria-expanded={expanded} aria-controls="rv-sidebar"
            className="orbit-icon orbit-menu" onClick={() => {
              setExpanded(!expanded);
              if (!expanded) requestAnimationFrame(() => header.current?.querySelector<HTMLButtonElement>('nav button')?.focus());
            }}>
            {expanded ? <X size={19} aria-hidden /> : <Menu size={19} aria-hidden />}
          </button>
        </div>
      </div>
    </header>
  );
}

export function OrbitFrame(props: DesignFrameProps) {
  return (
    <div className={'rv-shell orbit ' + (props.dark ? 'orbit-dark' : 'orbit-light')}>
      <Header {...props} />
      <main className="orbit-boundary rv-content">
        {props.page === 'home' ? props.children : <div className="orbit-subpage">{props.children}</div>}
      </main>
    </div>
  );
}

const periods: DesignPeriod[] = ['1H', '24H', '7D'];
const minutes = { '1H': 60, '6H': 360, '24H': 1440, '7D': 10080 };
const stepMinutes = { '1H': 1, '6H': 2, '24H': 12, '7D': 60 };
type Rate = DesignDashboardProps['rates'][number];

function stamp(ms: number, week: boolean) {
  const date = new Date(ms);
  return week ? date.getMonth() + 1 + '/' + date.getDate() : date.toTimeString().slice(0, 5);
}

// Use actual report times for the x axis. Each missing interval breaks the
// line, so an outage never appears as zero traffic or an interpolated value.
function plot(rates: Rate[], period: DesignPeriod, asOf: number) {
  const span = minutes[period] * 60000;
  const step = stepMinutes[period] * 60000;
  const end = asOf || rates.at(-1)?.time || 0;
  const start = end - span;
  const points = rates.filter(row => row.time >= start && row.time <= end &&
    Number.isFinite(row.up) && Number.isFinite(row.down) && row.up >= 0 && row.down >= 0);
  if (!points.length) return null;
  const peak = points.reduce((max, p) => Math.max(max, p.up, p.down), 0);
  const [unit, factor] = peak >= 1000 ? ['Gbps', .001] : peak > 0 && peak < 1 ? ['Kbps', 1000] : ['Mbps', 1];
  const target = (peak * factor || 1) / 4;
  const base = 10 ** Math.floor(Math.log10(target));
  const tick = base * ([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(n => n * base >= target) ?? 10);
  const x = (time: number) => 720 * (time - start) / span;
  const level = (value: number) => value * factor * 25 / tick;
  const lines = (['up', 'down'] as const).map(track => {
    let line = '', area = '', run = '', first = 0;
    points.forEach((point, i) => {
      const prev = points[i - 1];
      const pos = x(point.time);
      const y = 100 - level(point[track]);
      if (!prev || point.time - prev.time > step * 1.5) {
        first = pos;
        run = `M${pos} ${y}`;
      } else {
        const middle = (x(prev.time) + pos) / 2;
        run += ` C${middle} ${100 - level(prev[track])} ${middle} ${y} ${pos} ${y}`;
      }
      if (i === points.length - 1 || points[i + 1].time - point.time > step * 1.5) {
        line += run + (pos === first ? ' h0' : '');
        if (pos !== first) area += run + ` L${pos} 100 H${first}Z`;
      }
    });
    return { line, area, track };
  });
  return { points, start, span, lines, tick, x, level, unit, factor };
}

type ChartProps = Pick<DesignDashboardProps, 'period' | 'rates' | 'asOf'>;

function BandwidthPlot({ period, rates, asOf }: ChartProps) {
  const { t } = useTranslation('settings');
  const [focus, setFocus] = useState<number | null>(null);
  const id = useId();
  const chart = useMemo(() => plot(rates, period, asOf), [rates, period, asOf]);
  if (!chart) return <p className="orbit-empty">{t('dashboard.design.noBandwidthReportsInThisRange')}</p>;
  const { points, start, span, lines, tick, x, level, unit, factor } = chart;
  const labels = { up: t('dashboard.design.inbound'), down: t('dashboard.design.outbound') };
  const last = points.length - 1;
  const index = Math.min(last, focus ?? last);
  const point = points[index];
  const percent = x(point.time) / 7.2;
  const week = period === '7D';
  const time = stamp(point.time, week) + (week ? ' ' + stamp(point.time, false) : '');
  const format = (value: number) => value > 0 && value * factor < .1 ? '<0.1' : (value * factor).toFixed(1);
  const inspect = (event: PointerEvent<HTMLDivElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    const time = start + (event.clientX - box.left) * span / box.width;
    setFocus(points.reduce((best, item, i) =>
      Math.abs(item.time - time) < Math.abs(points[best].time - time) ? i : best, 0));
  };
  return <>
    <div className="orbit-legend">
      {lines.map(({ track }) => (
        <div key={track}><i />{labels[track]}<b>{format(points[last][track])}</b>{unit}</div>
      ))}
    </div>
    <div className="orbit-chart">
      <div className="orbit-axis">
        {[4, 3, 2, 1, 0].map(n => <div key={n}>{Number((n * tick).toPrecision(4))}</div>)}
      </div>
      <svg viewBox="0 0 720 100" preserveAspectRatio="none" aria-hidden>
        {lines.slice().reverse().map(({ track, line, area }) => {
          const color = track === 'up' ? 'var(--accent)' : 'var(--violet)';
          return (
            <g key={track}>
              <defs>
                <linearGradient id={id + track} x2="0%" y2="100%">
                  <stop stopColor={color} stopOpacity=".28" />
                  <stop offset="1" stopColor={color} stopOpacity="0" />
                </linearGradient>
              </defs>
              {area && <path d={area} fill={`url(#${id + track})`} />}
              <path d={line} stroke={color} strokeWidth="2" vectorEffect="non-scaling-stroke" fill="none"
                strokeLinecap="round" />
            </g>
          );
        })}
      </svg>
      <div className={'orbit-timeline' + (week ? ' orbit-week' : '')}>
        {Array.from({ length: week ? 8 : 7 }, (_, i) => (
          <span key={i}>{stamp(start + span * i / (week ? 7 : 6), week)}</span>
        ))}
      </div>
      <div className="orbit-inspect" tabIndex={0} role="slider"
        aria-label={t('dashboard.design.inspectBandwidth')}
        aria-valuemin={0} aria-valuemax={last} aria-valuenow={index}
        aria-valuetext={time + ' ' + lines.map(({ track }) => labels[track] + ' ' + format(point[track]) + ' ' + unit).join(' ')}
        onPointerDown={inspect} onPointerMove={inspect}
        onPointerLeave={event => { if (event.pointerType !== 'touch') setFocus(null); }}
        onFocus={() => setFocus(previous => previous ?? last)} onBlur={() => setFocus(null)}
        onKeyDown={event => {
          if (event.key === 'Escape') return setFocus(null);
          const next: Record<string, number> = {
            ArrowLeft: index - 1, ArrowRight: index + 1, ArrowDown: index - 1, ArrowUp: index + 1, Home: 0, End: last,
          };
          if (Object.hasOwn(next, event.key)) {
            event.preventDefault();
            setFocus(Math.max(0, Math.min(last, next[event.key])));
          }
        }}>
        {focus != null && <>
          <div style={{ left: percent + '%' }}>
            {lines.map(({ track }) => <i key={track} style={{ bottom: level(point[track]) + '%' }} />)}
          </div>
          <aside style={percent > 50 ? { right: `min(calc(${100 - percent}% + 8px), 100% - 140px)` }
            : { left: `min(calc(${percent}% + 8px), 100% - 140px)` }}>
            <b>{time}</b>
            {lines.map(({ track }) => <span key={track}>{labels[track]}　{format(point[track])} {unit}</span>)}
          </aside>
        </>}
      </div>
    </div>
  </>;
}

function Bandwidth({ period, rates, asOf, setPeriod, chartState, retry }: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  return (
    <section className="orbit-panel">
      <div className="orbit-title">
        <h2>{t('dashboard.design.bandwidth')}</h2>
        <div className="orbit-period" role="group" aria-label={t('dashboard.design.timeRange')}>
          {periods.map(key => (
            <button type="button" key={key} onClick={() => setPeriod(key)} aria-pressed={period === key}>
              {t('dashboard.design.period.' + key)}
            </button>
          ))}
        </div>
      </div>
      {chartState === 'ready' ? <BandwidthPlot key={period} {...{ period, rates, asOf }} /> :
        <Status retry={retry} state={chartState} />}
    </section>
  );
}

function Status({ state, retry }: Pick<DesignDashboardProps, 'retry'> & {
  state: 'pending' | 'error';
}) {
  const { t } = useTranslation('settings');
  return state === 'error'
    ? <div className="orbit-empty" role="alert">
        {t('dashboard.design.couldNotLoadData')}
        <button type="button" onClick={retry}>{t('dashboard.states.retry')}</button>
      </div>
    : <p className="orbit-empty" role="status">{t('common:app.loading')}</p>;
}

function bytes(value: number): [string, string] {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let i = 0;
  while (value >= 1000 && i + 1 < units.length) {
    value /= 1000;
    i++;
  }
  return [value.toFixed(i === 0 || value >= 100 ? 0 : value >= 10 ? 1 : 2), units[i]];
}

function Ranking({ nodes, go, open, nodeState, retry }: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const ordered = nodes.flatMap(node => node.traffic != null && node.traffic >= 0 && Number.isFinite(node.traffic)
    ? [{ ...node, traffic: node.traffic }] : []).sort((a, b) => b.traffic - a.traffic).slice(0, 5);
  const peak = ordered[0]?.traffic || 1;
  return (
    <section className="orbit-panel">
      <div className="orbit-title">
        <h2>{t('dashboard.design.topNodesByTraffic')}</h2>
        <button type="button" onClick={() => go('nodes')}>
          {t('dashboard.design.allNodes')} <ArrowRight size={15} aria-hidden />
        </button>
      </div>
      {nodeState !== 'ready' ? <Status state={nodeState} retry={retry} /> :
        !ordered.length ? <p className="orbit-empty">
          {nodes.length ? t('dashboard.design.noNodeTrafficThisMonth')
            : t('dashboard.design.addNodeToRank')}
        </p> :
        <div className="orbit-ranking">
          {ordered.map((node, index) => {
            const [number, unit] = bytes(node.traffic);
            return (
              <button type="button" key={node.id} title={node.name} onClick={() => open('node', node)}
                aria-label={`${index + 1} ${node.name} ${number} ${unit}`}>
                <span className="orbit-rank">0{index + 1}</span>
                <span className="orbit-name">{node.city || node.name}</span>
                {node.code && <span className="orbit-code">{node.code}</span>}
                <span className="orbit-meter" aria-hidden>
                  <i style={{ width: (node.traffic / peak) * 100 + '%' }} />
                </span>
                <span className="orbit-amount">{number} <small>{unit}</small></span>
              </button>
            );
          })}
        </div>}
    </section>
  );
}

export function OrbitDashboard(props: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const { nodes, rules, connections, monthly, dark, go, open, zh, nodeState, routeState } = props;
  const online = nodes.filter(n => n.online).length;
  const all = online > 0 && online === nodes.length && nodeState === 'ready';
  const status = nodeState === 'pending' ? t('common:app.loading') :
    nodeState === 'error' ? t('dashboard.design.statusUnavailable') :
    !nodes.length ? t('dashboard.cards.noNodes') :
    all ? t('dashboard.cards.allOnline') : (t('dashboard.design.onlineCount', { count: online }));
  const amount = monthly ? bytes(monthly.down + monthly.up) : ['—', ''];
  const stats: [string, string | number, string, LucideIcon, string][] = [
    [t('dashboard.cards.nodesOnline'), nodeState === 'ready' ? online : '—', nodeState === 'ready' ? ' / ' + nodes.length : '', Server, 'nodes'],
    [t('dashboard.design.activeRules'), routeState === 'ready' ? rules.filter(n => n.enabled).length : '—',
      routeState === 'ready' ? ' / ' + rules.length : '', Network, 'rules'],
    [t('dashboard.studio.connections'), connections?.toLocaleString(zh ? 'zh-CN' : 'en') ?? '—', '', Activity, 'traffic'],
    [t('dashboard.design.monthlyTraffic'), amount[0], ' ' + amount[1], ArrowLeftRight, 'traffic'],
  ];
  return (
    <>
      <section className="orbit-hero">
        <OrbitGlobe nodes={nodeState === 'ready' ? nodes : []} open={open} dark={dark} />
        <div className="orbit-overview">
          <div className="orbit-heading">
            <h1>{t('dashboard.title')}</h1>
            <span data-online={all}><i />{status}</span>
          </div>
          <div className="orbit-stats">
            {stats.map(([name, value, suffix, Icon, link]) => (
              <button type="button" key={name} onClick={() => go(link)}>
                <span><Icon size={17} aria-hidden />{name}</span>
                <strong data-long={String(value).length + suffix.length > 8 || undefined}>
                  {value}<small>{suffix}</small>
                </strong>
              </button>
            ))}
          </div>
          <div className="orbit-actions">
            <button type="button" onClick={() => open('create')}>
              <Plus size={18} aria-hidden />{t('dashboard.studio.rule')}
            </button>
            <button type="button" onClick={() => open('addNode')}>
              <RadioTower size={17} aria-hidden />{t('dashboard.studio.node')}
            </button>
          </div>
        </div>
      </section>
      <div className="orbit-panels">
        <Bandwidth {...props} />
        <Ranking {...props} />
      </div>
    </>
  );
}
