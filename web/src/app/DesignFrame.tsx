import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { useLocation, useNavigate } from 'react-router';
import { Activity, ArrowLeftRight, ChartNoAxesCombined, LayoutDashboard, Megaphone, ScrollText, Server, Settings2, UsersRound, type LucideIcon } from 'lucide-react';
import { SkinDialog } from '@/components/shared/SkinDialog';
import { useSession } from '@/features/auth/useSession';
import { homePath } from '@/features/auth/access';
import { DesignContext, type DesignActions } from '@/features/dashboard/designModel';
import { CoastFrame } from '@/features/dashboard/Coast';
import { OrbitFrame } from '@/features/dashboard/Orbit';
import { GridFrame } from '@/features/dashboard/Grid';
import { FluxFrame } from '@/features/dashboard/Flux';
import { Navigation, activeNavItem } from './Navigation';
import { usePanelEvents } from './PanelEvents';
import { ShellDialog } from './ShellDialog';
import { StudioRail, StudioToolbar } from './StudioShell';
import { SessionLog, useSessionActivity } from './SessionLog';
import type { RelvoNavItem } from './plugins';
import { useShellContext } from './shellContext';
import { useTheme } from './theme';

const frames = { coast: CoastFrame, orbit: OrbitFrame, grid: GridFrame, flux: FluxFrame };
const trafficPath = '/dashboard?view=traffic';

interface Props {
  items: RelvoNavItem[];
  label: string;
  traffic: boolean;
  children: ReactNode;
}

export function DesignFrame({ items, label, traffic, children }: Props) {
  const { me } = useSession();
  const { theme, skin, toggleTheme, setSkin } = useTheme();
  const { viewMode, registerPaletteCommand, paletteOpen, setPaletteOpen } = useShellContext();
  const { t, i18n } = useTranslation('common');
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const { connected } = usePanelEvents();
  const activities = useSessionActivity(items);
  const [dialog, setDialog] = useState<'gallery' | 'events' | 'profile' | null>(null);
  const close = () => setDialog(null);
  const admin = viewMode === 'admin';
  const zh = i18n.language.startsWith('zh');
  const dark = theme === 'dark';
  const can = (path: string) => items.some(item => item.path === path);
  const dashboard = can('/dashboard') && (!admin || me?.role === 'super_admin');
  const rules = can('/routes') ? '/routes' : '/portal';
  const nav: DesignActions['nav'] = [];
  const targets: Record<string, string> = {};
  const full = skin === 'coast';
  function add(id: string, path: string, short: string, Icon: LucideIcon) {
    const item = items.find(entry => entry.path === path);
    if (!item) return;
    targets[id] = path;
    nav.push([id, t(full ? item.labelKey : 'studio.' + short), Icon]);
  }
  if (dashboard) add('home', '/dashboard', 'overview', LayoutDashboard);
  add('nodes', '/nodes', 'nodes', Server);
  add('rules', rules, 'routes', ArrowLeftRight);
  add('users', '/users', 'users', UsersRound);
  add('diag', '/diag', skin === 'studio' ? 'diagShort' : 'diag', Activity);
  add('status', '/status', 'status', Megaphone);
  if (dashboard && admin) {
    targets.traffic = trafficPath;
    nav.push(['traffic', t(full ? 'studio.trafficAnalysis' : 'studio.traffic'), ChartNoAxesCombined]);
  }
  nav.push(['events', t(full ? 'studio.eventLog' : skin === 'studio' ? 'studio.logs' : 'studio.events'), ScrollText]);
  add('settings', '/settings', 'settings', Settings2);
  const active = activeNavItem(items, pathname);
  const parent = items.find(item => item.id === active?.parentId) ?? active;
  const page = traffic ? 'traffic' : Object.keys(targets).find(key => targets[key] === parent?.path) ?? active?.id ?? '';
  const primaryPaths = new Set(Object.values(targets));
  // Keep standalone extensions reachable when their parent is outside this view.
  const accountItems = items.filter(item => item.path !== '/dashboard' && !primaryPaths.has(item.path)
    && !items.some(entry => entry.id === item.parentId && primaryPaths.has(entry.path)));
  function go(id: string) {
    if (id === 'events') return setDialog('events');
    const to = targets[id] ?? (id === 'home' ? homePath(me, !admin) : undefined);
    if (to) void navigate(to, { state: { viewMode } });
  }
  const open: DesignActions['open'] = (action, item) => {
    if (action === 'search') setPaletteOpen(true);
    else if (action === 'gallery' || action === 'profile' || action === 'events') setDialog(action);
    else if (action === 'create' && can(rules)) void navigate(rules + '?create=1', { state: { viewMode } });
    else if ((action === 'addNode' || action === 'createNode') && can('/nodes')) void navigate('/nodes?create=1');
    else if (action === 'node' && item && can('/nodes')) void navigate('/nodes?edit=' + encodeURIComponent(item.id));
    else if (action === 'rule' && item && can('/routes')) void navigate('/routes', { state: { detailId: item.id } });
  };
  useEffect(() => registerPaletteCommand({
    id: 'studio.gallery', labelKey: 'theme.choose', run: () => setDialog('gallery'),
  }), [registerPaletteCommand]);
  useEffect(() => registerPaletteCommand({
    id: 'studio.events', labelKey: 'studio.logTitle', run: () => setDialog('events'),
  }), [registerPaletteCommand]);
  useEffect(() => {
    if (admin && dashboard) return registerPaletteCommand({
      id: 'studio.traffic', labelKey: 'studio.traffic', path: trafficPath,
    });
  }, [admin, dashboard, registerPaletteCommand]);
  useEffect(() => { if (paletteOpen) setDialog(null); }, [paletteOpen]);

  const actions: DesignActions = {
    page, title: label, nav, go, open, zh, admin, connected, dark, toggleTheme,
    userName: t(admin ? 'account.admin' : 'account.user'),
  };
  // The outlet stays mounted when switching layouts, including unfinished forms.
  const [outlet] = useState(() => document.createElement('div'));
  const anchor = useCallback((host: HTMLDivElement | null) => {
    if (host) host.append(outlet);
  }, [outlet]);
  const slot = <div className="rv-outlet" ref={anchor} />;
  const Frame = skin === 'studio' ? null : frames[skin];
  return (
    <DesignContext.Provider value={{ ...actions, activities }}>
      {Frame ? <Frame {...actions} targets={targets}>{slot}</Frame> : (
        <div className={'rv-shell studio' + (dark ? ' st-night' : '')}>
          <StudioRail items={items} nav={nav} page={page} targets={targets} log={() => setDialog('events')} />
          <main className="st-main rv-content">
            <StudioToolbar items={accountItems} label={label} />
            {slot}
          </main>
        </div>
      )}
      {createPortal(children, outlet)}
      {dialog === 'gallery' && <SkinDialog theme={theme} skin={skin} setSkin={setSkin} close={close} />}
      {dialog === 'profile' && <ShellDialog label={t('studio.profile')} className="rv-menu-sheet rv-account-menu" onDismiss={close}>
        <Navigation items={accountItems} close={close} />
      </ShellDialog>}
      {dialog === 'events' && <SessionLog activities={activities} close={close} />}
    </DesignContext.Provider>
  );
}
