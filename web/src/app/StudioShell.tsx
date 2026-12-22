import { useSiteName } from './siteIdentity';
import {
  ChevronDown, Circle, GalleryHorizontalEnd, Languages, LayoutGrid,
  LogOut, Moon, Route, Search, Settings, Sun, UserRound,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useNavigate } from 'react-router';
import { Brand } from '@/components/shared/Brand';
import { SkinDialog } from '@/components/shared/SkinDialog';
import { canManageSecurity, homePath } from '@/features/auth/access';
import { useSession } from '@/features/auth/useSession';
import type { DesignFrameProps } from '@/features/dashboard/designModel';
import { LOCALE_STORAGE_KEY } from '@/lib/i18n';
import { activeNavItem, ViewSwitcher } from './Navigation';
import { usePanelEvents } from './PanelEvents';
import type { RelvoNavItem } from './plugins';
import { useShellContext } from './shellContext';
import { useTheme } from './theme';
import '../styles/studio-shell.css';

type Items = { items: RelvoNavItem[] };

function StudioBrand({ mobile = false }: { mobile?: boolean }) {
  const { viewMode } = useShellContext();
  const { me } = useSession();
  const siteName = useSiteName();
  const { t } = useTranslation('common');
  return (
    <Link className={mobile ? 'st-wordmark' : 'st-brand'} to={homePath(me, viewMode === 'portal')}
      state={{ viewMode }} aria-label={siteName + ' · ' + t('nav.home')}>
      <Brand className="studio-mark" compact />
      <span className="rv-sitename">{siteName}</span>
    </Link>
  );
}

function StudioGallery({ mobile = false }: { mobile?: boolean }) {
  const { theme, skin, setSkin } = useTheme();
  const { t } = useTranslation('common');
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className={mobile ? 'st-tool st-mgallery' : 'st-item st-gallery'}
        aria-label={t('theme.choose')} title={t('theme.choose')} aria-haspopup="dialog" onClick={() => setOpen(true)}>
        <GalleryHorizontalEnd size={mobile ? 19 : 21} strokeWidth={mobile ? 2 : 1.9} aria-hidden />
        {!mobile && t('studio.themes')}
      </button>
      {open && createPortal(
        <SkinDialog theme={theme} skin={skin} setSkin={setSkin}
          close={() => setOpen(false)} />, document.body,
      )}
    </>
  );
}

type RailProps = Items & Pick<DesignFrameProps, 'nav' | 'targets' | 'page'> & { log: () => void };

export function StudioRail({ items, nav, targets, page, log }: RailProps) {
  const { t } = useTranslation('common');
  const { viewMode } = useShellContext();
  return (
    <nav id="rv-sidebar" className="st-rail" data-dense={nav.length > 6 || undefined} aria-label={t('nav.menu')}>
      <StudioBrand />
      {nav.map(([id, label, icon]) => {
        const Icon = id === 'home' ? LayoutGrid : id === 'rules' ? Route : id === 'settings' ? Settings : icon;
        const body = <><Icon size={21} strokeWidth={1.9} aria-hidden />{label}</>;
        if (id === 'events') return (
          <button type="button" className="st-item" data-page={id} key={id}
            aria-haspopup="dialog" title={t('studio.logTitle')} onClick={log}>{body}</button>
        );
        const item = items.find(entry => entry.path === targets[id]);
        const title = item ? t(item.labelKey) : t('studio.trafficAnalysis');
        return (
          <Link className="st-item" key={id} data-page={id} to={targets[id]} state={{ viewMode }}
            aria-label={title} title={title} aria-current={page === id ? 'page' : undefined}>{body}</Link>
        );
      })}
      <StudioGallery />
    </nav>
  );
}

function ProfileMenu({ items, onOpen }: Items & { onOpen: (open: boolean) => void }) {
  const { me, logout } = useSession();
  const { viewMode, paletteOpen } = useShellContext();
  const { t, i18n } = useTranslation('common');
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const ref = useRef<HTMLDivElement>(null);
  const close = () => ref.current?.hidePopover();
  const active = activeNavItem(items, pathname);
  const language = i18n.language.startsWith('zh') ? 'en' : 'zh';
  const languageLabel = language === 'en' ? 'English' : '中文';
  const changeLanguage = () => {
    void i18n.changeLanguage(language);
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, language);
    } catch { /* Use the current page's locale when storage is unavailable. */ }
    close();
  };
  useEffect(() => { if (paletteOpen) close(); }, [paletteOpen]);
  return (
    <div id="studio-profile" ref={ref} popover="auto" role="dialog" aria-label={t('studio.profile')}
      onToggle={event => {
        const open = event.newState === 'open';
        onOpen(open);
        if (open) event.currentTarget.querySelector<HTMLElement>('button:not(:disabled), a[href]')?.focus({ preventScroll: true });
      }}>
      {canManageSecurity(me) && me?.tenant_id && <ViewSwitcher close={close} />}
      <nav aria-label={t('nav.menu')}>
        <Link to="/account/security" state={{ viewMode }} onClick={close}
          aria-current={pathname === '/account/security' ? 'page' : undefined}>
          <UserRound aria-hidden />{t('nav.account')}
        </Link>
        {items.map(item => {
          const Icon = item.icon ?? Circle;
          return (
            <Link key={item.id} to={item.path} state={{ viewMode }} onClick={close}
              aria-current={item === active ? 'page' : undefined}>
              <Icon className="rv-nav-icon" />{t(item.labelKey)}
            </Link>
          );
        })}
      </nav>
      <button type="button" title={languageLabel} onClick={changeLanguage}>
        <Languages aria-hidden />{t('actions.switchLanguage')}<span lang={language}>{languageLabel}</span>
      </button>
      <button type="button" onClick={() => {
        close();
        void logout().then(() => void navigate('/login', { replace: true }));
      }}>
        <LogOut aria-hidden />{t('logout', { ns: 'auth' })}
      </button>
    </div>
  );
}

export function StudioToolbar({ items, label }: Items & { label: string }) {
  const { t } = useTranslation('common');
  const { theme, toggleTheme, setPaletteOpen, viewMode } = useShellContext();
  const { me } = useSession();
  const { connected } = usePanelEvents();
  const dark = theme === 'dark';
  const themeLabel = t(dark ? 'theme.light' : 'theme.dark');
  const personal = viewMode === 'portal';
  const admin = canManageSecurity(me);
  const [profileOpen, setProfileOpen] = useState(false);

  return (
    <>
      <header className="st-toolbar">
        <StudioBrand mobile />
        <div className="st-status">
          <strong>{t(personal ? 'studio.personal' : 'studio.workspace')}</strong>
          <i data-offline={!connected || undefined} />
          {t(connected ? 'studio.connected' : 'studio.disconnected')}
        </div>
        <nav aria-label={t('nav.breadcrumb')} className="rv-crumb sr-only">
          <span aria-current="page">{label}</span>
        </nav>
        <div className="st-tools rv-tools">
          <StudioGallery mobile />
          <button className="st-find st-tool rv-search" type="button" aria-label={t('actions.openPalette')}
            aria-keyshortcuts="Control+k Meta+k" aria-haspopup="dialog" onClick={() => setPaletteOpen(true)}>
            <Search size={17} aria-hidden /><span>{t('studio.search')}</span>
            <kbd>{/Mac|iPhone|iPad/.test(globalThis.navigator?.platform ?? '') ? '⌘' : 'Ctrl'} K</kbd>
          </button>
          <button className="st-tool" type="button" aria-label={t('theme.toggle')}
            aria-pressed={dark} title={themeLabel} onClick={toggleTheme}>
            {dark ? <Sun size={19} aria-hidden /> : <Moon size={19} aria-hidden />}
          </button>
          <button className="st-profile rv-menu" type="button" aria-label={t('studio.profile')} title={t('studio.profile')}
            popoverTarget="studio-profile" aria-haspopup="dialog" aria-expanded={profileOpen}>
            <b>{admin ? 'A' : 'U'}</b>
            <span>{t(admin ? 'account.admin' : 'account.user')}</span>
            <ChevronDown size={15} aria-hidden />
          </button>
        </div>
      </header>
      <ProfileMenu items={items} onOpen={setProfileOpen} />
    </>
  );
}
