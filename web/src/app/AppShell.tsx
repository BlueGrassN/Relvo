import { useSiteIdentity } from './siteIdentity';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, Outlet, useLocation, useNavigate } from 'react-router';
import { ArrowLeft, Compass } from 'lucide-react';
import { useSession } from '@/features/auth/useSession';
import { homePath } from '@/features/auth/access';
import { getBootConfig } from '@/lib/boot';
import { CommandPalette } from './CommandPalette';
import { RouteBoundary } from './RouteBoundary';
import { activeNavItem, navigationItem } from './Navigation';
import { PanelEventsProvider } from './PanelEvents';
import { DesignFrame } from './DesignFrame';
import type { RelvoNavItem } from './plugins';
import {
  ShellContext,
  filterNavByView,
  viewModeForRole,
  type PaletteCommand,
  type ShellContextValue,
  type ViewMode,
} from './shellContext';
import { useTheme } from './theme';
import './featureI18n';

export interface AppShellProps {
  /** Capability-filtered navigation (base + plugin). */
  navItems: readonly RelvoNavItem[];
  baseNavIds: ReadonlySet<string>;
}

export function AppShell({ navItems, baseNavIds }: AppShellProps) {
  const { t } = useTranslation('common');
  const { me } = useSession();
  const identity = useSiteIdentity();
  const location = useLocation();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const path = location.pathname.toLowerCase().replace(/\/+$/, '');
  const current = activeNavItem(navItems, path);
  const shared = path === '/dashboard' || path === '/account/security' || path === '/diag' || path === '/status' || current?.group === 'portal';
  // Keep the perspective with its history entry on shared screens. Back,
  // forward and direct admin links cannot leave the wrong menu selected.
  const viewMode = path === '/portal' || (path === '/dashboard' && me?.role !== 'super_admin')
    || (shared && location.state?.viewMode === 'portal' && me?.tenant_id)
    ? 'portal' : viewModeForRole(me?.role, me?.scopes);
  const setViewMode = useCallback((next: ViewMode) => {
    void navigate(homePath(me, next === 'portal'), { state: { viewMode: next } });
  }, [me, navigate]);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [extraCommands, setExtraCommands] = useState<PaletteCommand[]>([]);

  const registerPaletteCommand = useCallback((command: PaletteCommand) => {
    setExtraCommands((prev) => [...prev.filter((entry) => entry.id !== command.id), command]);
    return () => setExtraCommands((prev) => prev.filter((entry) => entry !== command));
  }, []);

  const traffic = viewMode === 'admin' && path === '/dashboard' && new URLSearchParams(location.search).get('view') === 'traffic';
  const label = traffic ? t('studio.traffic') : current ? t(navigationItem(current).labelKey)
    : path === '/account/security' ? t('nav.account') : t('app.notFoundTitle');
  useEffect(() => {
    const title = document.title;
    document.title = label + ' · ' + (identity?.name || getBootConfig().siteTitle || 'Relvo');
    return () => { document.title = title; };
  }, [label, identity]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        if (event.repeat || document.querySelector(
          'dialog[open]:not(.rv-palette, .rv-menu-sheet), [role="dialog"][aria-modal="true"]:not(dialog)',
        )) return;
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    setPaletteOpen(false);
    window.scrollTo(0, 0);
  }, [location.pathname, traffic]);

  // Import targets the signed-in tenant and cannot inherit another account's setup.
  const delegatedSetup = path === '/routes' && location.state?.workspaceSetup !== undefined;
  const visibleNavItems = useMemo(
    () => filterNavByView(navItems, viewMode, baseNavIds)
      .filter(item => !delegatedSetup || item.id !== 'import').map(navigationItem),
    [navItems, viewMode, baseNavIds, delegatedSetup],
  );

  const shellValue = useMemo<ShellContextValue>(
    () => ({
      pluginPages: visibleNavItems.filter(item => !baseNavIds.has(item.id)),
      viewMode, setViewMode, theme, toggleTheme,
      paletteOpen, setPaletteOpen, registerPaletteCommand,
    }),
    [viewMode, setViewMode, theme, toggleTheme, paletteOpen, registerPaletteCommand, visibleNavItems, baseNavIds],
  );


  return (
    <ShellContext.Provider value={shellValue}>
      <PanelEventsProvider>
        <DesignFrame items={visibleNavItems} label={label} traffic={traffic}>
          <RouteBoundary key={location.pathname}>
            <Outlet />
          </RouteBoundary>
        </DesignFrame>
        {paletteOpen ? <CommandPalette navItems={visibleNavItems} extraCommands={extraCommands} /> : null}
      </PanelEventsProvider>
    </ShellContext.Provider>
  );
}

export function NotFoundPage() {
  const { me } = useSession();
  const home = homePath(me);
  const { t } = useTranslation('common');
  return (
    <div className="rv-empty min-h-[60vh]">
      <Compass size={38} className="mb-3 text-primary" aria-hidden />
      <h1 className="rv-title">{t('app.notFoundTitle')}</h1>
      <p>{t('app.notFoundBody')}</p>
      <Link to={home} className="rv-btn rv-primary mt-3">
        <ArrowLeft aria-hidden />{t('nav.home')}
      </Link>
    </div>
  );
}
