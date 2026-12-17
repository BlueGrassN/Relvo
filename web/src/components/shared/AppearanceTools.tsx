import { Languages, Moon, Sun, Palette } from 'lucide-react';
import { useContext, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ThemeContext, useThemePreference } from '../../app/theme';
import { LOCALE_STORAGE_KEY } from '../../lib/i18n';

import { SkinDialog } from './SkinDialog';

export function SkinButton({ compact = false }: { compact?: boolean }) {
  const [choosing, setChoosing] = useState(false);
  const preference = useContext(ThemeContext);
  const { t } = useTranslation('common');
  if (!preference) return null;
  const { theme, skin, setSkin } = preference;
  return <>
    <button type="button" className={compact ? 'rv-icon-btn' : 'rv-btn'} aria-haspopup="dialog"
      aria-label={t('theme.choose')} title={t('theme.choose')} onClick={() => setChoosing(true)}>
      <Palette aria-hidden />{!compact && t('theme.choose')}
    </button>
    {choosing && <SkinDialog theme={theme} skin={skin} setSkin={setSkin}
      close={() => setChoosing(false)} />}
  </>;
}

function Tools({ theme, toggleTheme }: ReturnType<typeof useThemePreference>) {
  const { t, i18n } = useTranslation('common');
  const dark = theme === 'dark';
  const language = i18n.language?.toLowerCase().startsWith('zh') ? 'en' : 'zh';
  const languageLabel = language === 'en' ? 'English' : '中文';
  const changeLanguage = () => {
    void i18n.changeLanguage(language);
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, language);
    } catch {
      // Current language remains in i18next until reload if storage is unavailable.
    }
  };
  return (
    <div className="rv-tools">
      <button
        className="rv-icon-btn"
        type="button"
        aria-label={t('actions.switchLanguage')}
        title={languageLabel}
        onClick={changeLanguage}
      >
        <Languages aria-hidden />
        <span lang={language}>{language === 'en' ? 'EN' : languageLabel}</span>
      </button>
      <SkinButton compact />
      <button
        className="rv-icon-btn"
        type="button"
        aria-label={t('theme.toggle')}
        aria-pressed={dark}
        title={dark ? t('theme.light') : t('theme.dark')}
        onClick={toggleTheme}
      >
        {dark ? <Sun key="sun" aria-hidden /> : <Moon key="moon" aria-hidden />}
      </button>
    </div>
  );
}

function StandaloneTools() {
  const preference = useThemePreference();
  return <ThemeContext.Provider value={preference}><Tools {...preference} /></ThemeContext.Provider>;
}

/** The public pages also render standalone, outside the router's theme provider. */
export function AppearanceTools() {
  const preference = useContext(ThemeContext);
  return preference ? <Tools {...preference} /> : <StandaloneTools />;
}
