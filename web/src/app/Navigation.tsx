import { useSiteName } from './siteIdentity';
import { useState, type SyntheticEvent } from 'react';
import {
  Circle, LayoutGrid, LogOut, ShieldCheck, UserRound, UserRoundCog, X,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useNavigate } from 'react-router';
import { AppearanceTools } from '../components/shared/AppearanceTools';
import { Brand } from '../components/shared/Brand';
import { canManageSecurity, homePath } from '../features/auth/access';
import { useSession } from '../features/auth/useSession';
import { groupNavItems, type RelvoNavItem } from './plugins';
import { useShellContext, type ViewMode } from './shellContext';

export function activeNavItem(items: readonly RelvoNavItem[], pathname: string) {
  pathname = pathname.toLowerCase();
  return items.reduce<RelvoNavItem | undefined>((active, item) => {
    const normalized = item.path.toLowerCase();
    const matches = pathname === normalized || (normalized !== '/' && pathname.startsWith(normalized + '/'));
    return matches && (!active || active.path.length < item.path.length) ? item : active;
  }, undefined);
}

/** The public routes plugin shares a label with /routes. Disambiguate it in both shell menus. */
export function navigationItem(item: RelvoNavItem): RelvoNavItem {
  if (item.id === 'portal-home' && item.labelKey === 'nav.routes') {
    return { ...item, labelKey: 'nav.myRoutes', icon: item.icon ?? UserRoundCog };
  }
  return item;
}

export function ViewSwitcher({ close }: { close?: () => void }) {
  const { t } = useTranslation('common');
  const { viewMode, setViewMode } = useShellContext();
  const switchView = (next: ViewMode) => {
    if (next === viewMode) return;
    setViewMode(next);
    close?.();
  };
  return (
    <div className="rv-switch" role="group" aria-label={t('view.switch')}>
      {(['admin', 'portal'] as const).map((mode) => {
        const Icon = mode === 'admin' ? LayoutGrid : UserRound;
        return (
          <button
            key={mode}
            type="button"
            aria-pressed={viewMode === mode}
            aria-label={t(`view.${mode}`)}
            data-tip={t(`view.${mode}`)}
            onClick={() => switchView(mode)}
          >
            <Icon size={15} aria-hidden /><span>{t(`view.${mode}`)}</span>
          </button>
        );
      })}
    </div>
  );
}

export function AccountShortcut() {
  const { t } = useTranslation('common');
  const { me } = useSession();
  const { viewMode } = useShellContext();
  const role = me?.role;
  const roleName = role === 'super_admin' ? t('account.superAdmin')
    : role === 'admin' ? t('account.admin')
    : role === 'user' ? t('account.user') : role;
  const RoleIcon = canManageSecurity(me) ? ShieldCheck : UserRound;
  return (
    <Link className="rv-profile" to="/account/security" state={{ viewMode }}
      title={t('nav.account')} aria-label={t('nav.account') + ' · ' + roleName}>
      <span className="rv-avatar"><RoleIcon size={18} aria-hidden /></span>
      <span className="truncate">{roleName}</span>
    </Link>
  );
}

function Identity({ close }: { close?: () => void }) {
  const { t } = useTranslation('common');
  const { logout } = useSession();
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const { viewMode } = useShellContext();
  const logoutLabel = t('logout', { ns: 'auth' });
  return (
    <footer className="rv-identity">
      <Link to="/account/security" state={{ viewMode }} onClick={close} data-tip={t('nav.account')}
        aria-label={t('nav.account')}
        aria-current={pathname.toLowerCase().replace(/\/+$/, '') === '/account/security' ? 'page' : undefined}>
        <UserRound className="rv-nav-icon" aria-hidden /><span>{t('nav.account')}</span>
      </Link>
      <button
        type="button"
        className="rv-icon-btn"
        onClick={() => {
          close?.();
          void logout().then(() => void navigate('/login', { replace: true }));
        }}
        aria-label={logoutLabel}
        data-tip={logoutLabel}
        title={logoutLabel}
      >
        <LogOut aria-hidden />
      </button>
    </footer>
  );
}

export function Navigation({ items, close, compact = false }: {
  items: RelvoNavItem[];
  close?: () => void;
  compact?: boolean;
}) {
  const siteName = useSiteName();
  const { t } = useTranslation('common');
  const { me } = useSession();
  const { viewMode } = useShellContext();
  const { pathname } = useLocation();
  const active = activeNavItem(items, pathname);
  const [tip, setTip] = useState<{ text: string; y: number } | null>(null);
  const clearTip = () => setTip(null);
  const showTip = (event: SyntheticEvent) => {
    if (!compact) return;
    const item = (event.target as Element).closest<HTMLElement>('[data-tip]');
    if (!item?.dataset.tip) return clearTip();
    const { top, height } = item.getBoundingClientRect();
    setTip({ text: item.dataset.tip, y: top + height / 2 });
  };
  return (
    <div className="rv-navigation" onMouseOver={showTip} onMouseLeave={clearTip}
      onFocus={showTip} onBlur={clearTip} onKeyDown={event => { if (event.key === 'Escape') clearTip(); }}
      onScrollCapture={clearTip} onClick={clearTip}>
      <header>
        <Link to={homePath(me, viewMode === 'portal')} state={{ viewMode }} onClick={close} aria-label={siteName}>
          <Brand compact={compact} />
        </Link>
        {close ? (
          <button type="button" className="rv-icon-btn" data-initial-focus onClick={close} aria-label={t('nav.closeMenu')}>
            <X aria-hidden />
          </button>
        ) : null}
      </header>
      {items.length > 0 && <nav aria-label={t('nav.menu')}>
        {groupNavItems(items).map(({ group, items: links }) => {
          const entries = links.map((item) => {
            const Icon = item.icon ?? Circle;
            return (
              <Link key={item.id} to={item.path} aria-label={t(item.labelKey)} data-tip={t(item.labelKey)}
                state={{ viewMode }} aria-current={item === active ? 'page' : undefined} onClick={close}>
                <Icon className="rv-nav-icon" />
                <span className="truncate">{t(item.labelKey)}</span>
              </Link>
            );
          });
          return (
            <div key={group} data-group={group}>
              {viewMode === 'admin' && <h2>{t(`nav.group.${group}`)}</h2>}
              {entries}
            </div>
          );
        })}
      </nav>}
      {close && <AppearanceTools />}
      {canManageSecurity(me) && me?.tenant_id ? <ViewSwitcher close={close} /> : null}
      <Identity close={close} />
      {compact && tip && (
        <span className="rv-nav-tip" key={tip.text} aria-hidden style={{ top: tip.y }}>{tip.text}</span>
      )}
    </div>
  );
}
