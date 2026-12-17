import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';

import enAuth from '../locales/en/auth.json';
import enCommon from '../locales/en/common.json';
import enRoutes from '../locales/en/routes.json';
import enStatus from '../locales/en/status.json';
import zhAuth from '../locales/zh/auth.json';
import zhCommon from '../locales/zh/common.json';
import zhRoutes from '../locales/zh/routes.json';
import zhStatus from '../locales/zh/status.json';
import { getBootConfig } from './boot';

// Public auth screens need common and auth. The standalone status screen
// also uses routes for localized errors, including when the host overrides it.
const resources = {
  zh: {
    common: zhCommon,
    auth: zhAuth,
    routes: zhRoutes,
    status: zhStatus,
  },
  en: {
    common: enCommon,
    auth: enAuth,
    routes: enRoutes,
    status: enStatus,
  },
} as const;

/** Non-secret locale preference key written by SettingsPage (single source; never tokens/credentials). */
export const LOCALE_STORAGE_KEY = 'relvo.locale';

export type SupportedLocale = 'zh' | 'en';

/**
 * Boot locale resolution (pure, tested): a stored `relvo.locale`
 * pref wins only when it is exactly `zh` or `en`; anything else
 * (missing, malformed, other language) falls back to the boot
 * default from the server payload, itself validated to `zh`/`en`
 * with `zh` as the final fallback.
 */
export function resolveBootLocale(
  stored: string | null | undefined,
  bootDefault: string | undefined,
): SupportedLocale {
  if (stored === 'zh' || stored === 'en') return stored;
  return bootDefault === 'en' ? 'en' : 'zh';
}

function readStoredLocale(): string | null {
  try {
    return globalThis.localStorage?.getItem(LOCALE_STORAGE_KEY) ?? null;
  } catch {
    // Storage unavailable (private mode / SSR): boot default applies.
    return null;
  }
}

export function initI18n(): typeof i18n {
  if (!i18n.isInitialized) {
    const { defaultLocale } = getBootConfig();
    void i18n.use(initReactI18next).init({
      resources,
      lng: resolveBootLocale(readStoredLocale(), defaultLocale),
      fallbackLng: 'en',
      defaultNS: 'common',
      interpolation: { escapeValue: false },
    });
  }
  return i18n;
}

export default i18n;
