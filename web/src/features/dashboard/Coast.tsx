import { useSiteName } from '../../app/siteIdentity';
import { useTranslation } from 'react-i18next';
import { useEffect, useId, useMemo, useState, type CSSProperties, type PointerEvent } from 'react';
import {
  Activity, ChartPie, Check, ChevronDown, ChevronRight, ChevronsUpDown, GalleryVerticalEnd,
  GitFork, Globe, Moon, PanelLeft, Plus, Search, Server, Sun, Wifi,
} from 'lucide-react';
import { ShellDialog } from '@/app/ShellDialog';
import { Brand } from '@/components/shared/Brand';
import { resolveBaseHref } from '@/lib/boot';
import { flagUrl } from './StudioRanking';
import type { DesignFrameProps, DesignDashboardProps } from './designModel';
import './Coast.css';

function Sidebar({ model, dismiss, compact = false }: {
  model: DesignFrameProps;
  dismiss?: () => void;
  compact?: boolean;
}) {
  const siteName = useSiteName();
  const { t } = useTranslation('settings');
  const { nav, page, admin, userName, go, open, dark } = model;
  const [tip, setTip] = useState<{ label: string; y: number } | null>(null);
  const gallery = t('common:theme.choose');
  const account = t('common:studio.profile');
  const role = admin ? t('dashboard.design.administrator') : t('dashboard.design.personalAccount');
  const visit = (id: string) => {
    dismiss?.();
    go(id);
  };
  const primary = (key: string) => ['home', 'nodes', 'rules', 'users', 'diag', 'status'].includes(key);
  const sections = [
    { name: t('dashboard.design.workspace'), links: nav.filter(([key]) => primary(key)) },
    { name: t('common:nav.group.system'), links: nav.filter(([key]) => !primary(key)) },
  ];
  return (
    <aside className={'c-side' + (dismiss ? '' : ' rv-sidebar')} id={dismiss ? 'coast-drawer' : 'rv-sidebar'}
      onKeyDown={e => { if (e.key === 'Escape') setTip(null); }}
      onBlur={() => setTip(null)} onScroll={() => setTip(null)}>
      <button type="button" className="c-brand" onClick={() => visit('home')} data-initial-focus aria-label={siteName}>
        <Brand compact inverse={dark} className="studio-mark" /><span className="rv-sitename">{siteName}</span>
      </button>
      <nav className="c-links" aria-label={t('common:nav.menu')}>
        {sections.filter(section => section.links.length).map(section => (
          <div key={section.name}>
            <small>{section.name}</small>
            {section.links.map(([key, name, Icon]) => {
              const label = key === 'home' ? t('common:nav.dashboard') : name;
              const href = model.targets[key];
              const attrs = {
                'data-page': key,
                className: page === key ? 'sel' : undefined, title: label, 'aria-label': label,
                'aria-current': page === key ? 'page' as const : undefined,
                onFocus: (e: { currentTarget: HTMLElement }) => {
                  if (!compact) return;
                  const { top, height } = e.currentTarget.getBoundingClientRect();
                  setTip({ label, y: top + height / 2 });
                },
              };
              const content = <><Icon size={19} aria-hidden /><span>{label}</span></>;
              return href ? (
                <a key={key} {...attrs} href={typeof document === 'undefined' ? href : resolveBaseHref(href)}
                  onClick={event => {
                    if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                    event.preventDefault();
                    visit(key);
                  }}>{content}</a>
              ) : <button key={key} type="button" {...attrs} onClick={() => visit(key)}>{content}</button>;
            })}
          </div>
        ))}
      </nav>
      <button type="button" className="c-versions" aria-label={gallery} title={gallery} aria-haspopup="dialog"
        onClick={() => { dismiss?.(); open('gallery'); }}>
        <GalleryVerticalEnd size={19} aria-hidden /><span>{t('common:studio.themes')}</span><ChevronsUpDown size={16} aria-hidden />
      </button>
      <button type="button" className="c-user" aria-haspopup="dialog" aria-label={userName + ' · ' + account} title={account}
        onClick={() => { dismiss?.(); open('profile'); }}>
        <b>{Array.from(userName)[0]?.toUpperCase()}</b>
        <span>{userName}<small>{role}</small></span>
        <ChevronDown size={15} aria-hidden />
      </button>
      {compact && tip && <span className="rv-nav-tip" aria-hidden style={{ top: tip.y }}>{tip.label}</span>}
    </aside>
  );
}

const compactKey = 'relvo.compactNav';

export function CoastFrame(props: DesignFrameProps) {
  const { t } = useTranslation('settings');
  const { page, title, zh, dark, toggleTheme, open, children } = props;
  const [drawer, setDrawer] = useState(false);
  const [compact, setCompact] = useState(() => {
    try { return globalThis.localStorage?.getItem(compactKey) === 'true'; } catch { return false; }
  });
  useEffect(() => {
    const media = window.matchMedia('(max-width: 1080px)');
    const resize = () => { if (!media.matches) setDrawer(false); };
    const shortcut = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') setDrawer(false);
    };
    media.addEventListener('change', resize);
    window.addEventListener('keydown', shortcut);
    return () => {
      media.removeEventListener('change', resize);
      window.removeEventListener('keydown', shortcut);
    };
  }, []);
  const toggle = () => {
    setCompact(!compact);
    try { localStorage.setItem(compactKey, String(!compact)); } catch { /* retain this page's preference */ }
  };
  const collapseLabel = compact ? t('common:nav.expand') : t('common:nav.collapse');
  const mode = dark ? t('dashboard.design.lightMode') : t('dashboard.design.darkMode');
  const menu = t('common:nav.menu');
  return (
    <div className={'rv-shell coast' + (dark ? ' c-night' : '') + (drawer ? ' c-show' : '')}
      data-compact={compact || undefined}>
      <Sidebar model={props} compact={compact} />
      {drawer && (
        <ShellDialog label={menu} className="rv-menu-sheet c-drawer" onDismiss={() => setDrawer(false)}>
          <Sidebar model={props} dismiss={() => setDrawer(false)} />
        </ShellDialog>
      )}
      <div className="c-body">
        <header className="rv-bar">
          <button type="button" className="rv-collapse" aria-label={collapseLabel} title={collapseLabel}
            aria-expanded={!compact} aria-controls="rv-sidebar" onClick={toggle}>
            <PanelLeft size={19} aria-hidden />
          </button>
          <button type="button" className="rv-menu" aria-label={menu} aria-expanded={drawer} aria-haspopup="dialog"
            onClick={() => setDrawer(true)}><PanelLeft size={19} aria-hidden /></button>
          <span className="rv-crumb"><span aria-current="page">{page === 'home' && zh ? t('common:nav.dashboard') : title}</span></span>
          <button type="button" className="c-search rv-search" aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k"
            aria-label={t('common:actions.search')} onClick={() => open('search')}>
            <Search size={17} aria-hidden /><span>{t('dashboard.design.searchNodesRules')}</span>
            <kbd>{/Mac|iPhone|iPad/.test(globalThis.navigator?.platform ?? '') ? '⌘' : 'Ctrl'} K</kbd>
          </button>
          <span className="rv-tools">
            <button type="button" title={mode} aria-label={mode} aria-pressed={dark} onClick={toggleTheme}>
              {dark ? <Sun size={20} aria-hidden /> : <Moon size={19} aria-hidden />}
            </button>
          </span>
        </header>
        <main className="rv-content">{children}</main>
      </div>
    </div>
  );
}

// Use the design's cubic easing. Each missing sample terminates the curve
// so a disconnected interval is never drawn as measured traffic.
function paths(values: (number | null)[], width: number, height: number, max: number) {
  const step = width / Math.max(1, values.length - 1);
  let start = 0, stroke = '', area = '', run = '';
  const y = (n: number) => height - n * height / max;
  values.forEach((value, i) => {
    if (value == null) return;
    const previous = values[i - 1];
    if (previous == null) {
      start = i;
      run = 'M' + i * step + ' ' + y(value);
    } else {
      run += ' C' + [(i - 0.53) * step, y(previous), (i - 0.47) * step, y(value), i * step, y(value)].join(' ');
    }
    if (values[i + 1] == null) {
      stroke += run + (start === i ? 'h0' : '');
      if (start !== i) area += run + ' V' + height + ' H' + start * step + 'Z';
    }
  });
  return { stroke, area };
}

function Line({ values, max, color, mini = false }: {
  values: (number | null)[]; max: number; color: string; mini?: boolean;
}) {
  const id = useId();
  const { stroke, area } = paths(values, mini ? 74 : 720, mini ? 38 : 200, max);
  return <g>
    <defs>
      <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
        <stop stopColor={color} stopOpacity={mini ? 0.32 : 0.28} />
        <stop offset="1" stopColor={color} stopOpacity="0" />
      </linearGradient>
    </defs>
    <path d={area} fill={'url(#' + id + ')'} />
    <path d={stroke} fill="none" stroke={color} strokeWidth={mini ? 2 : 2.4} strokeLinecap="round"
      vectorEffect="non-scaling-stroke" />
  </g>;
}

function Sparkline({ samples, color, title }: { samples: number[]; color: string; title: string }) {
  const values = samples.filter(value => Number.isFinite(value) && value >= 0);
  if (values.length < 2) return null;
  const low = Math.min(...values);
  const span = Math.max(...values) - low;
  const levels = values.map(n => span ? 10 + 80 * (n - low) / span : 50);
  return <svg viewBox="0 0 74 38" aria-hidden>
    <title>{title}</title><Line values={levels} color={color} max={100} mini />
  </svg>;
}

function amount(bytes: number) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let index = 0;
  while (bytes >= 1000 && index < units.length - 1) { bytes /= 1000; index++; }
  return [bytes.toFixed(index === 0 || bytes >= 100 ? 0 : bytes >= 10 ? 1 : 2), units[index]];
}

function dailyTotals(rows: DesignDashboardProps['daily']) {
  const days = new Map<number, number>();
  for (const row of rows) {
    const time = Date.parse(row.bucket_start);
    if (row.bucket_type !== 'day' || !Number.isFinite(time) || row.raw_in_bytes < 0 || row.raw_out_bytes < 0) continue;
    const bytes = row.raw_in_bytes + row.raw_out_bytes;
    if (Number.isFinite(bytes)) days.set(time, (days.get(time) ?? 0) + bytes);
  }
  return [...days].sort(([a], [b]) => a - b).map(([, bytes]) => bytes);
}

function Stats({ data }: { data: DesignDashboardProps }) {
  const { t } = useTranslation('settings');
  const { zh, nodes, nodeState, rules, routeState, connections, history, daily, monthly, go } = data;
  const days = useMemo(() => dailyTotals(daily), [daily]);
  const total = monthly ? amount(monthly.down + monthly.up) : ['—', ''];
  const label = (n: number) => n.toLocaleString(zh ? 'zh-CN' : 'en');
  const stats = [
    { Icon: Server, name: t('dashboard.cards.nodesOnline'), color: '#347cff', target: 'nodes',
      value: label(nodes.filter(n => n.online).length), unit: '/ ' + label(nodes.length), state: nodeState,
      samples: nodes.flatMap(n => n.traffic == null ? [] : [n.traffic]).sort((a, b) => a - b),
      hint: t('dashboard.design.nodeDistribution') },
    { Icon: GitFork, name: t('dashboard.design.activeRules'), color: '#8664f7', target: 'rules',
      value: label(rules.filter(r => r.enabled).length), unit: '/ ' + label(rules.length), state: routeState,
      samples: rules.map(r => r.traffic_used_bytes).sort((a, b) => a - b),
      hint: t('dashboard.design.ruleDistribution') },
    { Icon: Activity, name: t('dashboard.studio.connections'), color: '#00b593', target: 'traffic',
      value: connections == null ? '—' : label(connections), unit: '', state: nodeState, samples: history,
      hint: t('dashboard.design.recentActiveConnections') },
    { Icon: ChartPie, name: t('dashboard.design.thisMonth'), color: '#fc9942', target: 'traffic',
      value: total[0], unit: total[1], state: routeState, samples: days,
      hint: t('dashboard.design.dailyForwardedTraffic') },
  ];
  return <div className="c-panel c-stats">
    {stats.map(({ Icon, name, color, value, unit, target, state, samples, hint }) => (
      <button key={name} type="button" style={{ '--hue': color } as CSSProperties}
        data-long={value.length + unit.length > 8 || undefined} onClick={() => go(target)}>
        <span><i><Icon size={18} strokeWidth={2.2} aria-hidden /></i>{name}</span>
        <strong>{state === 'pending' ? '…' : state === 'error' ? '—' : <>{value}<small>{unit}</small></>}</strong>
        {state === 'ready' && <Sparkline samples={samples} color={color} title={hint} />}
      </button>
    ))}
  </div>;
}

const intervals = { '1H': 60_000, '6H': 120_000, '24H': 1_800_000, '7D': 3_600_000 };
const periods = ['1H', '24H', '7D'] as const;

function bandwidth({ rates, period }: DesignDashboardProps) {
  // A timestamp gap is distinct from a real sample of zero Mbps.
  const step = intervals[period];
  const start = rates[0]?.time;
  const end = rates.at(-1)?.time;
  if (!Number.isFinite(start) || end == null || !Number.isFinite(end)) return null;
  const last = Math.max(0, Math.round((end - start) / step));
  const slots: (typeof rates[number] | undefined)[] = Array.from({ length: last + 1 });
  for (const row of rates) slots[Math.round((row.time - start) / step)] = row;
  const peak = slots.reduce((value, row) => Math.max(value, row?.up || 0, row?.down || 0), 0);
  const factor = peak >= 1000 ? 0.001 : peak > 0 && peak < 1 ? 1000 : 1;
  const unit = factor === 1 ? 'Mbps' : factor === 1000 ? 'Kbps' : 'Gbps';
  const target = (peak * factor || 1) / 4;
  const base = 10 ** Math.floor(Math.log10(target));
  const max = 4 * base * ([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find(n => n * base >= target) ?? 10);
  const series = (['up', 'down'] as const).map(key => slots.map(row =>
    row && Number.isFinite(row[key]) && row[key] >= 0 ? row[key] * factor : null));
  return { series, start, step, last, unit, max };
}

function Chart({ data, plot }: { data: DesignDashboardProps; plot: NonNullable<ReturnType<typeof bandwidth>> }) {
  const { t } = useTranslation('settings');
  const { period } = data;
  const { series, start, step, last, max, unit } = plot;
  const [hover, setHover] = useState<number | null>(null);
  const names = [t('dashboard.design.inbound'), t('dashboard.design.outbound')];
  const colors = ['var(--blue)', '#16c9ae'];
  const active = Math.min(last, hover ?? last);
  const time = (i: number, full = false) => {
    const date = new Date(start + i * step);
    const clock = date.toISOString().slice(11, 16);
    const day = (date.getUTCMonth() + 1) + '/' + date.getUTCDate();
    return full ? day + ' ' + clock + ' UTC' : period === '7D' ? day : clock;
  };
  const label = (n: number | null) => n == null ? '—' : n > 0 && n < 0.1 ? '<0.1' : n.toFixed(1);
  const inspect = (e: PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width) setHover(Math.max(0, Math.min(last, Math.round((e.clientX - rect.left) / rect.width * last))));
  };
  const ticks = Math.min(6, last);
  return <>
    <div className="c-legend">
      {names.map((name, i) => (
        <span key={name}>
          <b style={{ background: colors[i] }} />{name} <strong>{label(series[i][active])}</strong> {unit}
        </span>
      ))}
    </div>
    <div className="c-plot" role="slider" tabIndex={0} aria-valuemin={0} aria-valuemax={last}
      aria-valuenow={active} aria-label={t('dashboard.design.bandwidthKeys')}
      aria-valuetext={time(active, true) + ' ' + names.map((name, i) => name + ' ' + label(series[i][active]) + ' ' + unit).join(', ')}
      onPointerMove={inspect} onPointerDown={inspect} onPointerLeave={() => setHover(null)}
      onBlur={() => setHover(null)} onKeyDown={e => {
        if (e.key === 'ArrowLeft' || e.key === 'ArrowDown') setHover(Math.max(0, active - 1));
        else if (e.key === 'ArrowRight' || e.key === 'ArrowUp') setHover(Math.min(last, active + 1));
        else if (e.key === 'Home') setHover(0);
        else if (e.key === 'End') setHover(last);
        else if (e.key === 'Escape') setHover(null);
        else return;
        e.preventDefault();
      }}>
      {[4, 3, 2, 1, 0].map(n => (
        <div key={n} style={{ top: 100 - n * 25 + '%' }}><span>{Number((max * n / 4).toPrecision(3))}</span></div>
      ))}
      <svg viewBox="0 0 720 200" preserveAspectRatio="none" aria-hidden>
        {series.map((values, i) => <Line key={colors[i]} values={values} color={colors[i]} max={max} />)}
      </svg>
      {Array.from({ length: ticks + 1 }, (_, i) => (
        <small key={i} style={{ left: (i * 100) / (ticks || 1) + '%' }}>
          {time(Math.round(last * i / (ticks || 1)))}
        </small>
      ))}
      {hover != null && (
        <article style={{ left: active * 100 / (last || 1) + '%' }}>
          <b style={{ transform: 'translate(-' + active * 100 / (last || 1) + '%, -50%)' }}>{time(active, true)}</b>
          {series.map((values, i) => {
            const value = values[active];
            return value == null ? null : <i key={i} style={{ top: 100 - value * 100 / max + '%', background: colors[i] }} />;
          })}
        </article>
      )}
    </div>
  </>;
}

function Notice({ data, state, empty }: {
  data: DesignDashboardProps;
  state: DesignDashboardProps['nodeState'];
  empty: string;
}) {
  const { t } = useTranslation('settings');
  const { retry } = data;
  return <div className="c-notice" role={state === 'error' ? 'alert' : 'status'}>
    {state === 'error' ? <>
      {t('dashboard.design.couldNotLoadData')}
      <button type="button" onClick={retry}>{t('dashboard.states.retry')}</button>
    </> : state === 'pending' ? t('common:app.loading') : empty}
  </div>;
}

function Trend({ data }: { data: DesignDashboardProps }) {
  const { t } = useTranslation('settings');
  const { chartState, period, setPeriod } = data;
  const plot = bandwidth(data);
  return <section className="c-panel c-chart" aria-busy={chartState === 'pending'}>
    <div className="c-title">
      <h2>{t('dashboard.design.bandwidth')}</h2>
      <div role="group" aria-label={t('dashboard.design.timeRange')}>
        {periods.map(p => (
          <button key={p} type="button" className={p === period ? 'sel' : ''} aria-pressed={p === period}
            onClick={() => setPeriod(p)}>
            {t('dashboard.design.period.' + p)}
          </button>
        ))}
      </div>
    </div>
    {chartState === 'ready' && plot ? <Chart key={period} data={data} plot={plot} />
      : <Notice data={data} state={chartState} empty={t('dashboard.design.noBandwidthReportsInThisRange')} />}
  </section>;
}

const colors = ['#377cff', '#30cebc', '#ffaf50', '#9f89f5'];
const regions = [
  new Set('AU BD BN BT CN FJ HK ID IN JP KH KR LA LK MM MN MO MV MY NP NZ PH PK SG TH TW VN'.split(' ')),
  new Set('US CA MX'.split(' ')),
  new Set('AL AD AT BE BG BY CH CY CZ DE DK EE ES FI FR GB GR HR HU IE IS IT LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS SE SI SK UA'.split(' ')),
];

function breakdown({ nodes }: DesignDashboardProps, t: (key: string) => string) {
  const rows = nodes.filter(n => n.traffic != null && Number.isFinite(n.traffic) && n.traffic >= 0);
  const names = [t('dashboard.design.asiaPacific'), t('dashboard.design.nAmerica'), t('dashboard.design.europe'), t('dashboard.design.otherRegion')];
  const regional = rows.some(n => n.country_code);
  const groups: { name: string; bytes: number; color: string }[] = [];
  if (regional) {
    const totals = names.map(() => 0);
    for (const row of rows) {
      const index = regions.findIndex(group => group.has(row.country_code?.toUpperCase() ?? ''));
      totals[index < 0 ? 3 : index] += row.traffic ?? 0;
    }
    totals.forEach((bytes, i) => { if (bytes) groups.push({ name: names[i], bytes, color: colors[i] }); });
  } else {
    // Without region metadata, compare actual nodes instead of guessing locations.
    rows.sort((a, b) => (b.traffic ?? 0) - (a.traffic ?? 0));
    rows.forEach(({ name, traffic }, i) => {
      if (!traffic) return;
      if (i < 3) groups.push({ name, bytes: traffic, color: colors[i] });
      else if (i === 3) groups.push({ name: t('dashboard.design.other'), bytes: traffic, color: colors[i] });
      else groups[3].bytes += traffic;
    });
  }
  return { groups, total: groups.reduce((sum, row) => sum + row.bytes, 0), partial: rows.length < nodes.length };
}

function Regions({ data }: { data: DesignDashboardProps }) {
  const { t } = useTranslation('settings');
  const { go, nodeState } = data;
  const { groups, total, partial } = breakdown(data, t);
  const [focus, setFocus] = useState<number | null>(null);
  const selected = focus == null ? null : groups[focus];
  const [value, unit] = amount(selected?.bytes ?? total);
  const traffic = () => go('traffic');
  return <section className="c-panel c-regions">
    <div className="c-title">
      <h2>{t('dashboard.design.trafficShare')}</h2>
      <button type="button" onClick={traffic}>{t('dashboard.design.details')}<ChevronRight size={15} aria-hidden /></button>
    </div>
    {nodeState !== 'ready' || !total ?
      <Notice data={data} state={nodeState} empty={t('dashboard.design.noNodeTrafficThisMonth')} /> :
      <>
        <div className="c-donut">
          <svg viewBox="0 0 120 120" aria-hidden>
            {groups.map(({ bytes, color }, i) => {
              const share = 100 * bytes / total;
              const offset = groups.slice(0, i).reduce((sum, row) => sum + row.bytes, 0) * 100 / total;
              return (
                <circle key={color} cx={60} cy={60} r={51} transform="rotate(-90 60 60)" fill="none" stroke={color}
                  strokeWidth={focus === i ? 15 : 12} opacity={!selected || focus === i ? 1 : 0.46}
                  pathLength={100} strokeDasharray={share - Math.min(1, share * 0.1) + ' 100'} strokeDashoffset={-offset}
                  onPointerEnter={() => setFocus(i)} onPointerLeave={() => setFocus(null)} />
              );
            })}
          </svg>
          <span>{selected?.name ?? (partial ? t('dashboard.design.reported') : t('dashboard.design.totalTraffic'))}
            <strong>{value}<small> {unit}</small></strong>
          </span>
        </div>
        <div className="c-groups">
          {groups.map(({ name, bytes, color }, i) => (
            <button type="button" key={color} title={name} onPointerEnter={() => setFocus(i)}
              onPointerLeave={() => setFocus(null)} onFocus={() => setFocus(i)} onBlur={() => setFocus(null)}
              onClick={traffic}>
              <b style={{ background: color }} /><span>{name}</span>
              <strong>{(bytes * 100 / total).toFixed(1)}%</strong>
            </button>
          ))}
        </div>
      </>}
  </section>;
}

function Records({ data }: { data: DesignDashboardProps }) {
  const { t } = useTranslation('settings');
  const { nodes, nodeState, go, open, zh, activities } = data;
  return <>
    <section className="c-panel">
      <div className="c-title">
        <h2>{t('dashboard.design.nodeStatus')}</h2>
        <button type="button" onClick={() => go('nodes')}>
          {t('dashboard.design.allNodes')}<ChevronRight size={15} aria-hidden />
        </button>
      </div>
      {nodeState !== 'ready' || !nodes.length ?
        <Notice data={data} state={nodeState} empty={t('dashboard.cards.noNodes')} /> :
        nodes.slice(0, 4).map(node => {
          const flag = flagUrl(node.country_code);
          return (
            <button type="button" className="c-record" key={node.id} title={node.name} onClick={() => open('node', node)}>
              {flag ? <img width="24" height="18" alt="" src={flag} /> : <Globe size={20} aria-hidden />}
              <strong>{node.city || node.name}</strong>
              <span>{node.city ? node.name : node.provider}</span>
              <em data-offline={!node.online || undefined}>
                <Wifi size={14} aria-hidden />{!node.online ? t('dashboard.design.notOnline')
                  : node.latency == null ? t('dashboard.design.online') : Math.round(node.latency) + ' ms'}
              </em>
              <ChevronRight size={15} aria-hidden />
            </button>
          );
        })}
    </section>
    <section className="c-panel">
      <div className="c-title">
        <h2>{t('dashboard.design.recentActivity')}</h2>
        <button type="button" onClick={() => go('events')}>{t('dashboard.design.more')}<ChevronRight size={15} aria-hidden /></button>
      </div>
      {activities.length ? activities.slice(0, 4).map(({ label, id, at }) => (
        <button key={id} type="button" className="c-record c-activity" onClick={() => go('events')} title={label}>
          <Check size={16} color="#11b794" aria-hidden /><span>{label}</span>
          <small>{new Date(at).toLocaleTimeString(zh ? 'zh-CN' : 'en', { hour: '2-digit', minute: '2-digit' })}</small>
        </button>
      )) : <Notice data={data} state="ready" empty={t('dashboard.design.noRecentActivity')} />}
    </section>
  </>;
}

export function CoastDashboard(data: DesignDashboardProps) {
  const { t } = useTranslation('settings');
  const { nodes, nodeState, userName, asOf, open, nav } = data;
  const hour = new Date(asOf).getHours();
  const greeting = t('dashboard.design.' + (hour < 6 ? 'lateNight' : hour < 12 ? 'morning' : hour < 18 ? 'afternoon' : 'evening'), { userName });
  const offline = nodes.filter(node => !node.online).length;
  const health = nodeState === 'error' ? t('dashboard.design.couldNotLoadNodeStatus')
    : nodeState === 'pending' ? t('dashboard.design.checkingNodes')
    : !nodes.length ? t('dashboard.design.connectYourFirstNode')
    : offline ? t('dashboard.design.offlineCount', { count: offline })
    : t('dashboard.cards.allOnline');
  return (
    <div className="c-home">
      <div className="c-hero">
        <h1>{greeting}</h1>
        <p><i data-muted={nodeState !== 'ready' || !nodes.length || !!offline || undefined} />{health}</p>
        <div className="c-actions">
          {nav.some(([id]) => id === 'rules') && (
            <button type="button" onClick={() => open('create')}><Plus size={17} aria-hidden />{t('dashboard.studio.rule')}</button>
          )}
          {nav.some(([id]) => id === 'nodes') && (
            <button type="button" className="c-add" onClick={() => open('addNode')}>
              <Server size={16} aria-hidden />{t('dashboard.studio.node')}
            </button>
          )}
        </div>
      </div>
      <Stats data={data} />
      <div className="c-lower">
        <Trend data={data} />
        <Regions data={data} />
        <Records data={data} />
      </div>
    </div>
  );
}
