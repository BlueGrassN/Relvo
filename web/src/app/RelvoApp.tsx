import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { lazy, useLayoutEffect, useMemo, useState, type ComponentType, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { BrowserRouter, Route, Routes } from 'react-router';
import {
  Activity,
  ArrowLeftRight,
  DatabaseBackup,
  FileUp,
  LayoutDashboard,
  Server,
  Settings,
  Megaphone,
  UsersRound,
} from 'lucide-react';
import { homePath } from '@/features/auth/access';
import { AuthGuard } from '@/features/auth/AuthGuard';
import { PUBLIC_AUTH_ROUTES } from '@/features/auth/publicAuthRoutes';
import { SessionProvider, useSession } from '@/features/auth/useSession';
import { getBootConfig } from '@/lib/boot';
import { initI18n } from '@/lib/i18n';
import { canOpenPage } from './pageAccess';
import { LoadingRedirect, PageLoading } from './PageLoading';
import { RouteBoundary } from './RouteBoundary';
import { FEATURE_PLUGINS } from './featurePlugins';
import { dedupePluginsById, mergePlugins, RoutePathContext, RouteTransportContext, RouteTargetContext, RouteWizardSlotsContext, type RelvoNavItem, type RelvoPlugin } from './plugins';
import { ThemeContext, useThemePreference } from './theme';

initI18n();

const AppShell = lazy(() => import('./AppShell').then(m => ({ default: m.AppShell })));
const NotFoundPage = lazy(() => import('./AppShell').then(m => ({ default: m.NotFoundPage })));
const DashboardPage = lazy(() => import('@/features/dashboard/DashboardPage').then(m => ({ default: m.DashboardPage })));
const SettingsPage = lazy(() => import('@/features/dashboard/SettingsPage').then(m => ({ default: m.SettingsPage })));
const UsersPage = lazy(() => import('@/features/account/UsersPage').then(m => ({ default: m.UsersPage })));
const AccountSecurityPage = lazy(() => import('@/features/account/AccountSecurityPage').then(m => ({ default: m.AccountSecurityPage })));

const BASE_NAV_ITEMS: RelvoNavItem[] = [
  { id: 'dashboard', labelKey: 'nav.dashboard', path: '/dashboard', group: 'core', icon: LayoutDashboard },
  { id: 'routes', labelKey: 'nav.routes', path: '/routes', group: 'core', icon: ArrowLeftRight },
  { id: 'nodes', labelKey: 'nav.nodes', path: '/nodes', group: 'core', icon: Server },
  { id: 'users', labelKey: 'nav.users', path: '/users', group: 'core', icon: UsersRound },
  { id: 'diag', labelKey: 'nav.diag', path: '/diag', group: 'core', icon: Activity },
  { id: 'status', labelKey: 'nav.status', path: '/status', group: 'core', icon: Megaphone },
  { id: 'backup', labelKey: 'nav.backup', path: '/backup', group: 'system', parentId: 'settings', icon: DatabaseBackup },
  { id: 'import', labelKey: 'nav.import', path: '/import', group: 'core', parentId: 'routes', icon: FileUp },
  { id: 'settings', labelKey: 'nav.settings', path: '/settings', group: 'system', icon: Settings },
];

const BASE_NAV_IDS: ReadonlySet<string> = new Set(BASE_NAV_ITEMS.map((item) => item.id));

export interface RelvoAppProps {
  plugins?: RelvoPlugin[];
  /**
   * Capabilities granted by the host. When provided, it wins verbatim
   * (embedded applications and tests); when omitted, the shell fetches
   * `GET /capabilities` after sign-in and fails closed to `[]` on
   * error/absence. Plugin nav items and routes declaring a
   * `requiredCapability` outside the effective list are not rendered.
   */
  capabilities?: readonly string[];
}


function PanelsHost({ panels }: { panels: ComponentType[] }) {
  return panels.map((Panel, index) => <Panel key={index} />);
}

/** Visitors can read status without signing in. Apply the same
 * policy to the capability-filtered menus and the underlying routes. */
function ShellRoutes({ plugins }: { plugins: RelvoPlugin[] }) {
  const { capabilities, me, status } = useSession();
  const merged = useMemo(() => mergePlugins(plugins, capabilities), [plugins, capabilities]);
  const pathOptions = useMemo(() => ({ pathEditor: merged.routePathEditor, maxHops: merged.routeHopLimit }), [merged]);
  const allNavItems = useMemo(() => {
    const pages = new Set(['/dashboard', '/settings', '/users', ...merged.routes.map(r => r.path)]);
    return [...BASE_NAV_ITEMS, ...merged.navItems].filter(item =>
      pages.has(item.path) && canOpenPage(item.path, me, merged.navItems));
  }, [merged, me]);
  const publicStatus = status !== 'authenticated' && merged.routes.find(route => route.path === '/status');
  const guardedRoutes = merged.routes.filter(route => route !== publicStatus);
  const home = homePath(me);
  const protect = (path: string, element: ReactNode) => canOpenPage(path, me, merged.navItems)
    ? element : <LoadingRedirect to={path === '/settings' ? '/account/security' : home} replace />;
  const actor = JSON.stringify([me?.user_id, me?.role, me?.tenant_id, me?.auth_method, me?.scopes]);

  return (
    <RouteTransportContext.Provider value={merged.routeTransports}>
    <RoutePathContext.Provider value={pathOptions}>
    <RouteTargetContext.Provider value={merged.routeTargetEditor}>
    <RouteWizardSlotsContext.Provider value={merged.routeWizardSlots}>
      <Routes>
        {PUBLIC_AUTH_ROUTES.map(({ path, Component }) => (
          <Route key={path} path={path} Component={Component} />
        ))}
        {publicStatus && <Route path="/status" element={
          status === 'loading' ? <PageLoading /> : <RouteBoundary>{publicStatus.element}</RouteBoundary>
        } />}
        <Route element={<AuthGuard />}>
          <Route index element={<LoadingRedirect to={home} replace />} />
          <Route element={
            <RouteBoundary>
              <AppShell key={actor} navItems={allNavItems} baseNavIds={BASE_NAV_IDS} />
            </RouteBoundary>
          }>
            <Route path="/dashboard" element={protect('/dashboard', <DashboardPage />)} />
            <Route path="/users" element={protect('/users', <UsersPage />)} />
            <Route path="/settings" element={protect('/settings', <>
              <SettingsPage />
              <PanelsHost panels={merged.settingsPanels} />
            </>)} />
            <Route path="/account/security" element={
              <AccountSecurityPage><PanelsHost panels={merged.accountPanels} /></AccountSecurityPage>
            } />
            {guardedRoutes.map((route) => (
              <Route key={route.path} path={route.path} element={protect(route.path, route.element)} />
            ))}
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Route>
      </Routes>
    </RouteWizardSlotsContext.Provider>
    </RouteTargetContext.Provider>
    </RoutePathContext.Provider>
    </RouteTransportContext.Provider>
  );
}

export function RelvoApp({ plugins = [], capabilities }: RelvoAppProps) {
  // Apply the stored theme on every route (incl. /login cold load),
  // not only once the authenticated shell mounts.
  const preferences = useThemePreference();
  const { i18n } = useTranslation();
  useLayoutEffect(() => {
    document.documentElement.lang = i18n.language === 'en' ? 'en' : 'zh-CN';
  }, [i18n.language]);
  const [queryClient] = useState(() => new QueryClient());
  const basename = getBootConfig().secretBasePath || '/';
  // First-party feature plugins register by default; a host plugin
  // with the same id replaces the default instead of duplicating it.
  const effectivePlugins = useMemo(
    () => dedupePluginsById([...FEATURE_PLUGINS, ...plugins]),
    [plugins],
  );

  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter basename={basename}>
        <SessionProvider capabilitiesOverride={capabilities}>
          <ThemeContext.Provider value={preferences}>
            <ShellRoutes plugins={effectivePlugins} />
          </ThemeContext.Provider>
        </SessionProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
