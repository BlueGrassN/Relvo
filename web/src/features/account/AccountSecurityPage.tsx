import { BadgeCheck, Check, ChevronDown, Laptop, Moon, Palette, Sun } from 'lucide-react';
import { useEffect, useRef, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { SkinButton } from '@/components/shared/AppearanceTools';
import { CopyValue } from './management/InviteCode';
import { useTranslation } from 'react-i18next';
import { useShellContext } from '@/app/shellContext';
import { useSession } from '@/features/auth/useSession';
import { LOCALE_STORAGE_KEY } from '@/lib/i18n';
import { ChangePasswordForm } from './ChangePasswordForm';
import { Sessions } from './management/Sessions';
import './management/account.css';

export function AccountSecurityPage({ children }: { children?: ReactNode }) {
  const { t, i18n } = useTranslation('settings');
  const { me } = useSession();
  const { theme, toggleTheme } = useShellContext();

  const [search] = useSearchParams();
  const sessions = useRef<HTMLElement>(null);
  useEffect(() => {
    if (search.get('section') !== 'sessions') return;
    const frame = requestAnimationFrame(() => sessions.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, [search]);

  const setLocale = (lng: 'zh' | 'en'): void => {
    void i18n.changeLanguage(lng);
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, lng);
    } catch {
      // Storage unavailable (private mode): preference is best-effort only.
    }
  };

  const roleLabel = (role: string | undefined): string => {
    if (!role) return t('settings.account.none');
    if (role === 'super_admin') return t('settings.account.roleSuperAdmin');
    if (role === 'admin') return t('settings.account.roleAdmin');
    if (role === 'user') return t('settings.account.roleUser');
    return role;
  };

  return (
    <div className="rv-page account-page">
      <header>
        <h1 className="rv-title">{t('settings.accountSecurity.title')}</h1>
        <p className="rv-subtitle">{t('settings.accountSecurity.subtitle')}</p>
      </header>
      {!me?.tenant_id && <p className="rv-card account-body" role="status">{t('settings.account.noWorkspace')}</p>}
      <section className="rv-card account-profile" aria-label={t('settings.accountSecurity.title')}>
        <details className="account-channel">
          <summary>
            <BadgeCheck size={18} aria-hidden /><span>{t('settings.account.title')}</span>
            <span className="rv-badge">{roleLabel(me?.role)}</span>
            <ChevronDown size={17} aria-hidden />
          </summary>
          <div className="account-body">
            <div className="account-identifiers">
              {me?.user_id && <CopyValue key={me.user_id} label={t('settings.account.userId')} value={me.user_id} />}
              {me?.tenant_id && <CopyValue key={me.tenant_id + '-workspace'} label={t('settings.account.tenant')} value={me.tenant_id} />}
            </div>
            <dl className="account-dl">
              <Row label={t('settings.account.authMethod')} value={me?.auth_method === 'cookie-session' ? t('users.browser') : me?.auth_method} />
              <Row label={t('settings.account.scopes')} value={me?.scopes.join(', ') || t('settings.account.none')} />
            </dl>
          </div>
        </details>
        <details className="account-channel">
          <summary>
            <Palette size={18} aria-hidden /><span>{t('settings.preferences.title')}</span>
            <span className="rv-badge">{t(theme === 'dark' ? 'settings.preferences.themeDark' : 'settings.preferences.themeLight')}
              {' · '}{t(i18n.language.startsWith('zh') ? 'settings.preferences.localeZh' : 'settings.preferences.localeEn')}
            </span>
            <ChevronDown size={17} aria-hidden />
          </summary>
          <div className="account-body max-w-xl">
            <fieldset>
              <legend className="rv-label mb-2">{t('settings.preferences.theme')}</legend>
              <div className="grid grid-cols-2 gap-3">
                {(['light', 'dark'] as const).map((choice) => {
                  const Icon = choice === 'dark' ? Moon : Sun;
                  return (
                    <button key={choice} type="button" className="account-choice"
                      onClick={() => { if (theme !== choice) toggleTheme(); }} aria-pressed={theme === choice}>
                      <span className="account-preview" aria-hidden data-theme={choice} />
                      <span className="flex items-center gap-2">
                        <Icon size={16} aria-hidden />
                        {t(choice === 'dark' ? 'settings.preferences.themeDark' : 'settings.preferences.themeLight')}
                        {theme === choice && <Check size={16} aria-hidden className="ml-auto" />}
                      </span>
                    </button>
                  );
                })}
              </div>
            </fieldset>
            <SkinButton />
            <label htmlFor="preferredLanguage" className="flex items-center justify-between gap-3">
              {t('settings.preferences.locale')}
              <select id="preferredLanguage" className="rv-field max-w-44"
                value={i18n.language.startsWith('zh') ? 'zh' : 'en'}
                onChange={(event) => setLocale(event.target.value === 'zh' ? 'zh' : 'en')}>
                <option value="zh" lang="zh">{t('settings.preferences.localeZh')}</option>
                <option value="en" lang="en">{t('settings.preferences.localeEn')}</option>
              </select>
            </label>
          </div>
        </details>
        {me?.user_id && <ChangePasswordForm key={me.user_id} userId={me.user_id} />}
      </section>
      {children}
      <section className="rv-card" ref={sessions} tabIndex={-1} id="account-sessions">
        <header className="rv-card-head">
          <h2><Laptop aria-hidden />{t('settings.accountSecurity.sessionsTitle')}</h2>
        </header>
        {me?.user_id && <div className="account-body"><Sessions userId={me.user_id} /></div>}
      </section>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string | undefined }) {
  return <div><dt>{label}</dt><dd>{value ?? '—'}</dd></div>;
}
