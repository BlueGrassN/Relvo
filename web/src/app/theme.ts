import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useSyncExternalStore } from 'react';

import { appearancePreference } from './appearancePreference';
import { SKIN_ATTRIBUTE, skinPreference, readStoredSkin } from './skins';

export type ThemeMode = 'dark' | 'light';
export const THEME_STORAGE_KEY = 'relvo.theme';
export const THEME_ATTRIBUTE = 'data-relvo-theme';

export function parseTheme(value: string | null | undefined): ThemeMode {
  return value === 'dark' ? 'dark' : 'light';
}

export function nextTheme(theme: ThemeMode): ThemeMode {
  return theme === 'dark' ? 'light' : 'dark';
}

export const themePreference = appearancePreference(THEME_STORAGE_KEY, parseTheme);
export const readStoredTheme = themePreference.read;
const setSkin = skinPreference.select;
const setTheme = themePreference.select;

export function useThemePreference() {
  const skin = useSyncExternalStore(skinPreference.subscribe, readStoredSkin, readStoredSkin);
  const theme = useSyncExternalStore(themePreference.subscribe, readStoredTheme, readStoredTheme);
  const toggleTheme = useCallback(() => setTheme(nextTheme(theme)), [theme]);

  useLayoutEffect(() => {
    document.documentElement.setAttribute(THEME_ATTRIBUTE, theme);
    document.documentElement.setAttribute(SKIN_ATTRIBUTE, skin);
  }, [theme, skin]);

  return useMemo(() => ({ theme, toggleTheme, setTheme, skin, setSkin }), [theme, toggleTheme, skin]);
}

export const ThemeContext = createContext<ReturnType<typeof useThemePreference> | null>(null);

export function useTheme() {
  const context = useContext(ThemeContext);
  if (!context) throw new Error('useTheme must be used inside <RelvoApp>');
  return context;
}
