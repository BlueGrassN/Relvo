import { useSiteName } from '../../app/siteIdentity';
import { useTranslation } from 'react-i18next';
import { useState, useRef, useEffect } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Brand } from '@/components/shared/Brand';
import { flagUrl } from './StudioRanking';
import { dashboardKeys } from './dashboardApi';
import { validPair } from './designData';
import { resumeRoute, suspendRoute } from '../routes/routesApi';
import { canToggleRule } from '../routes/routeAccess';
import { navButtonProps, type DesignDashboardProps, type DesignFrameProps, type DesignNode, type DesignRule } from './designModel';
import './Flux.css';
import {
  ArrowUpRight,
  ArrowDownLeft,
  Plus,
  Menu,
  Sun,
  Moon,
  Search,
  SlidersHorizontal,
  Waypoints,
  GalleryVerticalEnd,
  Layers,
  X,
} from 'lucide-react'

export function FluxFrame({ go, open, page, dark, toggleTheme, nav, userName, children, zh }: DesignFrameProps) {
  const siteName = useSiteName();
  const { t } = useTranslation('settings');
  const [mobile, show] = useState(false);
  const header = useRef<HTMLElement>(null);
  const menu = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!mobile) return;
    const dismiss = (event: PointerEvent) => { if (!header.current?.contains(event.target as Node)) show(false); };
    const wide = window.matchMedia('(min-width: 921px)');
    const resized = () => show(false);
    document.addEventListener('pointerdown', dismiss);
    wide.addEventListener('change', resized);
    return () => {
      document.removeEventListener('pointerdown', dismiss);
      wide.removeEventListener('change', resized);
    };
  }, [mobile]);
  const tools = [
    [GalleryVerticalEnd, t('common:theme.choose'), () => open('gallery')],
    [Search, t('common:actions.search'), () => open('search')],
    [dark ? Sun : Moon, dark ? t('dashboard.design.lightMode') : t('dashboard.design.darkMode'), toggleTheme],
  ] as const;
  return <div className={'rv-shell flux' + (dark ? ' fx-dark' : '')}>
    <header className="fx-head" ref={header}
      onKeyDown={e => { if (e.key === 'Escape' && mobile) { show(false); menu.current?.focus(); } }}
      onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) show(false); }}>
      <div className="fx-frame">
        <button className="fx-brand" onClick={() => { show(false); go('home'); }} aria-label={siteName}>
          <Brand compact className="studio-mark" /><span className="rv-sitename">{siteName}</span>
        </button>
        <nav id="rv-sidebar" className={mobile ? 'shown' : ''} aria-label={t('common:nav.menu')}>
          {nav.map(([k, label, Icon]) => <button key={k} type="button" {...navButtonProps(k, label, zh)}
            onClick={() => { go(k); show(false); }}
            aria-current={page === k ? 'page' : undefined} className={page === k ? 'active' : ''}>
            <Icon size={17} aria-hidden />{label}
          </button>)}
        </nav>
        <div className="fx-tools">
          {tools.map(([Icon, label, action]) =>
            <button key={label} onClick={() => { show(false); action(); }} title={label} aria-label={label}>
              <Icon size={19} />
            </button>)}
          <button className="fx-avatar" aria-label={t('dashboard.design.account')} onClick={() => { show(false); open('profile'); }}>
            {userName[0].toUpperCase()}
          </button>
          <button className="fx-menu" ref={menu} aria-label={t('dashboard.design.menu')}
            aria-controls="rv-sidebar" aria-expanded={mobile} onClick={() => {
              show(!mobile);
              if (!mobile) requestAnimationFrame(() => header.current?.querySelector<HTMLButtonElement>('nav button')?.focus());
            }}>
            {mobile ? <X size={21} /> : <Menu size={21} />}
          </button>
        </div>
      </div>
    </header>
    <main className="fx-frame rv-content">{children}</main>
  </div>;
}

function Wires({ active, slots }: { active: number | null; slots: (DesignNode | undefined)[] }) {
  return (
    <svg className="fx-wires" viewBox="0 0 600 240" preserveAspectRatio="none" aria-hidden="true">
      {slots.map((node, i) => {
        if (!node) return null;
        const right = i > 2,
          y = 34 + (i % 3) * 86,
          d = right
            ? 'M300 120 C470 120 425 ' + y + ' 598 ' + y
            : 'M2 ' + y + ' C175 ' + y + ' 130 120 300 120'
        return (
          <g key={node.id} opacity={active !== null && i !== active ? 0.18 : 1}>
            <path
              d={d}
              stroke="var(--fx-wire)"
              strokeWidth="1.6"
              fill="none"
              vectorEffect="non-scaling-stroke"
            />
            <path
              d={d}
              stroke="var(--fx-light)"
              strokeWidth="2"
              strokeLinecap="round"
              fill="none"
              vectorEffect="non-scaling-stroke"
              pathLength={100}
              strokeDasharray="7 93"
              className="fx-flow" visibility={node.online ? 'visible' : 'hidden'}
              style={{
                animationDelay: -i * 0.61 - 0.25 + 's',
                animationDuration: 1.7 + (i % 3) * 0.34 + 's',
              }}
            />
            <circle cx={right ? 598 : 2} cy={y} r={4.5} fill="var(--fx-light)" />
          </g>
        )
      })}
    </svg>
  )
}

function Fabric({ nodes, open, go, rules, nodeState, routeState, retry, connections }: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const [active, focus] = useState<number | null>(null);
  const [mode, select] = useState(0);
  const online = nodes.filter(n => n.online);
  const rates = online.map(n => mode ? n.hourlyMbps : n.mbps);
  const total = rates.length && rates.every(n => n !== null) ? rates.reduce((a, b) => a + b, 0) : null;
  const slots: (DesignNode | undefined)[] = Array(6).fill(undefined);
  const visible = [...online, ...nodes.filter(n => !n.online)].slice(0, 6);
  const order = visible.length <= 2 ? [1, 4] : visible.length <= 4 ? [0, 5, 2, 3] : [0, 1, 2, 3, 5, 4];
  visible.forEach((n, i) => { slots[order[i]] = n; });
  const route = (i: number) => {
    const n = slots[i];
    if (!n) return <div key={i} />;
    const flag = flagUrl(n.country_code);
    const rate = mode ? n.hourlyMbps : n.mbps;
    return (
      <button
        key={n.id}
        className="fx-node" title={n.name}
        onClick={() => open('node', n)}
        onFocus={() => focus(i)}
        onBlur={() => focus(null)}
        onPointerEnter={() => focus(i)}
        onPointerLeave={() => focus(null)}
      >
        {flag ? <img src={flag} alt="" /> : <Waypoints size={18} aria-hidden />}
        <span>
          {n.city || n.name}
          <small>{!n.online ? t('dashboard.design.offline') : rate == null ? '— Mbps' : rate.toLocaleString(undefined, { maximumFractionDigits: 1 }) + ' Mbps'}</small>
        </span>
      </button>
    )
  }
  return (
    <div className="fx-card fx-net">
      <div className="fx-title">
        <Waypoints size={20} />
        {t('dashboard.design.trafficFlow')}
        <div className="fx-switch">
          {([t('dashboard.design.liveRate'), t('dashboard.design.hourly')]).map((label, i) => (
            <button key={label} className={mode === i ? 'on' : ''} onClick={() => select(i)}>
              {label}
            </button>
          ))}
        </div>
      </div>
      {nodeState === 'error' || !nodes.length ?
        <div className="fx-empty">
          <Waypoints size={48} />
          {nodeState === 'pending' ? '…' : nodeState === 'error' ?
            <button onClick={retry}>{t('dashboard.design.retryNodes')}</button> :
            <button onClick={() => open('addNode')}><Plus size={17} />{t('dashboard.design.connectYourFirstNode')}</button>}
        </div> : <div className="fx-fabric">
        <div>{[0, 1, 2].map(route)}</div>
        <div className="fx-canvas">
          <Wires active={active} slots={slots} />
          <button className="fx-router" onClick={() => go('nodes')} aria-label={t('dashboard.design.relayNodes')}>
            <span />
            <span />
            <span>
              <Brand compact inverse className="studio-mark" />
            </span>
          </button>
        </div>
        <div>{[3, 4, 5].map(route)}</div>
      </div>}
      <div className="fx-data">

        {([
          [nodeState === 'ready' ? online.length : null, t('dashboard.design.onlineShort'), 'nodes'],
          [routeState === 'ready' ? rules.filter(r => r.enabled).length : null, t('dashboard.design.activeRules'), 'rules'],
          [connections, t('dashboard.studio.connections'), 'traffic'],
          [total, t('dashboard.design.bandwidthMbps'), 'traffic'],
        ] as const).map(([n, label, key]) => (
          <button key={label} onClick={() => go(key)}>
            <small>{label}</small><strong>{n == null ? '—' : n.toLocaleString(undefined, { maximumFractionDigits: 1 })}</strong>
          </button>
        ))}
      </div>
    </div>
  );
}

function amount(bytes: number | null) {
  if (bytes === null) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let unit = 0;
  while (bytes >= 1000 && unit < units.length - 1) { unit++; bytes /= 1000; }
  return <>{bytes.toFixed(unit === 0 || bytes >= 100 ? 0 : bytes >= 10 ? 1 : 2)} <small>{units[unit]}</small></>;
}

function Usage({ go, daily, asOf, routeState }: DesignDashboardProps) {
  const { t, i18n } = useTranslation('settings');
  const [week, pick] = useState(false);
  const [bar, hover] = useState<number | null>(null);
  const day = 86_400_000;
  const today = Math.floor(asOf / day) * day;
  const count = week ? 7 : new Date(today).getUTCDate();
  const start = today - (count - 1) * day;
  const values = Array.from({ length: count }, (_, i) => ({ time: start + i * day, sum: null as number | null }));
  let down = 0, up = 0;
  for (const row of daily) {
    const point = values[(Date.parse(row.bucket_start) - start) / day];
    if (!point || row.bucket_type !== 'day' || !validPair(row.raw_out_bytes, row.raw_in_bytes)) continue;
    down += row.raw_out_bytes;
    up += row.raw_in_bytes;
    point.sum = (point.sum ?? 0) + row.raw_out_bytes + row.raw_in_bytes;
  }
  const samples = values.filter(v => v.sum !== null).length;
  const peak = Math.max(1, ...values.map(v => v.sum ?? 0));
  const last = values.findLastIndex(v => v.sum !== null);
  const active = Math.min(count - 1, bar ?? Math.max(0, last));
  const current = values[active];
  const point = bar === null ? null : current;
  const date = (time: number) => new Date(time).toISOString().slice(0, 10) + ' UTC';
  return <section className="fx-card fx-use">
    <div className="fx-title">
      <button onClick={() => { hover(null); pick(!week); }}>
        {week ? t('dashboard.design.lastWeek') : t('dashboard.design.thisMonth')}
        <SlidersHorizontal size={16} />
      </button>
      <button className="fx-more" onClick={() => go('traffic')} aria-label={t('dashboard.design.trafficDetails')}>
        <ArrowUpRight size={21} />
      </button>
    </div>
    <div className="fx-amount">{amount(point ? point.sum : samples ? down + up : null)}</div>
    <div className="fx-compare">
      {point ? date(point.time) : samples ? <><ArrowUpRight size={16} />{samples} <span>{t('dashboard.design.daysRecorded')}</span></>
        : routeState === 'pending' ? '…' : t('dashboard.design.noTrafficRecords')}
    </div>
    <div className="fx-bars" role={samples ? 'slider' : undefined} tabIndex={samples ? 0 : undefined}
      aria-label={samples ? t('dashboard.design.dailyTraffic') : undefined}
      aria-valuemin={samples ? 0 : undefined} aria-valuemax={samples ? count - 1 : undefined}
      aria-valuenow={samples ? active : undefined}
      aria-valuetext={samples ? t(current.sum === null ? 'dashboard.design.trafficMissing' : 'dashboard.design.trafficValue', {
        date: date(current.time), value: current.sum?.toLocaleString(i18n.language),
      }) : undefined}
      onFocus={() => hover(active)} onBlur={() => hover(null)}
      onPointerLeave={event => { if (!event.currentTarget.matches(':focus')) hover(null); }}
      onKeyDown={event => {
        if (event.key === 'Escape') return hover(null);
        const next: Record<string, number> = {
          ArrowLeft: active - 1, ArrowDown: active - 1, ArrowRight: active + 1, ArrowUp: active + 1,
          Home: 0, End: count - 1,
        };
        if (!Object.hasOwn(next, event.key)) return;
        event.preventDefault();
        hover(Math.max(0, Math.min(count - 1, next[event.key])));
      }}>
      {values.map(({ time, sum }, i) => (
        <div key={time} onPointerEnter={() => hover(i)} onPointerDown={() => hover(i)} aria-hidden style={{ height: '100%' }}>
          {sum !== null && <i style={{ height: Math.max(1, sum / peak * 98) + '%', animationDelay: i * 15 + 'ms' }}
            className={point?.time === time ? 'active' : ''} />}
        </div>
      ))}
    </div>
    <div className="fx-legend">
      {([t('dashboard.design.download'), t('dashboard.design.upload')]).map((label, i) => <div key={i}>
        <span>{i ? <ArrowUpRight size={15} /> : <ArrowDownLeft size={15} />}{label}</span>
        <strong>{amount(samples ? (i ? up : down) : null)}</strong>
      </div>)}
    </div>
  </section>;
}

function Rules({ rules, open, go, routeState, retry }: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const [filter, choose] = useState('');
  const client = useQueryClient();
  const change = useMutation({
    mutationFn: (rule: DesignRule) => rule.enabled ? suspendRoute(rule.id) : resumeRoute(rule.id),
    onSettled: async () => {
      await Promise.all([client.invalidateQueries({ queryKey: dashboardKeys.routes }), client.invalidateQueries({ queryKey: ['routes'] })]);
    },
  });
  const visible = rules.filter(r => !filter || r.protocol.split('/').includes(filter)).slice(0, 5);
  const labels = [t('dashboard.design.rule'), t('dashboard.design.ingress'), t('dashboard.design.target'), t('dashboard.design.protocol'), t('dashboard.design.status'), t('dashboard.design.enabled')];
  return <div className="fx-card fx-list">
    <div className="fx-title">
      {t('dashboard.design.rules')}
      <div className="fx-switch">
        {['', 'TCP', 'UDP'].map(l => <button key={l} className={filter === l ? 'on' : ''} aria-pressed={filter === l}
          onClick={() => choose(l)}>{l || (t('dashboard.design.all'))}</button>)}
      </div>
      <button onClick={() => go('rules')}>{t('dashboard.design.viewAll')}<ArrowUpRight size={16} /></button>
    </div>
    <div className="fx-tr fx-thead">{labels.map(label => <span key={label}>{label}</span>)}</div>
    {routeState === 'error' ? <button onClick={retry}>{t('dashboard.design.retryRules')}</button>
      : !visible.length && <p>{routeState === 'pending' ? '…' : t('dashboard.design.noMatchingRules')}</p>}
    {change.isError && <p role="alert">{t('dashboard.design.updateFailed')}</p>}
    {visible.map(r => <div className="fx-tr" key={r.id}>
      <button onClick={() => open('rule', r)}>
        <i><Layers size={17} /></i><span>{r.name}<small>{r.protocol} · :{r.port}</small></span>
      </button>
      <span>{r.node}:{r.port}</span><span>{r.target}</span><span>{r.protocol}</span>
      <span className={r.enabled ? 'ok' : ''}>{r.enabled ? t('common:status.active') :
        r.lifecycle_state === 'suspended' ? t('common:status.paused') : t('dashboard.design.disabled')}</span>
      <button role="switch" aria-label={r.name} aria-checked={r.enabled}
        disabled={change.isPending || !canToggleRule(r)}
        onClick={() => change.mutate(r)} />
    </div>)}
  </div>;
}

export function FluxDashboard(props: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const { connected } = props;
  return <>
    <div className="fx-lead">
      <h1>{t('dashboard.design.overview')}</h1>
      <small>{connected && <i />}{connected ? t('dashboard.design.live') : t('dashboard.design.polling')}</small>
      <button onClick={() => props.open('create')}><Plus size={19} />{t('dashboard.studio.rule')}</button>
    </div>
    <div className="fx-grid"><Fabric {...props} /><Usage {...props} /></div>
    <Rules {...props} />
  </>;
}
