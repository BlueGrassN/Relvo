import { DEFAULT_SKIN, SKINS, parseSkin, readStoredSkin } from './skins';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { appearancePreference } from './appearancePreference';
import { nextTheme, parseTheme, readStoredTheme } from './theme';

describe('console appearance', () => {
  it('defaults new sessions and unknown preferences to light', () => {
    for (const preference of [null, undefined, '', 'system', 'DARK']) {
      expect(parseTheme(preference)).toBe('light');
    }
    expect(readStoredTheme()).toBe('light');
  });

  it('respects either stored preference and toggles reversibly', () => {
    expect(nextTheme(parseTheme('dark'))).toBe('light');
    expect(nextTheme(parseTheme('light'))).toBe('dark');
  });
});

describe('Relvo visual themes', () => {
  it('defaults to Studio independently of the color mode', () => {
    expect(DEFAULT_SKIN).toBe('studio');
    expect(readStoredSkin()).toBe('studio');
    for (const value of [null, undefined, '', 'dark', 'other']) expect(parseSkin(value)).toBe('studio');
  });

  it('preserves all five theme choices', () => {
    expect(SKINS.map(parseSkin)).toEqual(['coast', 'orbit', 'studio', 'grid', 'flux']);
  });
});

describe('appearance storage', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('persists one appearance across all console pages', () => {
    const saved = new Map([['relvo.skin', 'orbit'], ['relvo.theme', 'dark']]);
    vi.stubGlobal('localStorage', { getItem: saved.get.bind(saved), setItem: saved.set.bind(saved) });
    const skin = appearancePreference('relvo.skin', parseSkin);
    const mode = appearancePreference('relvo.theme', parseTheme);
    expect([readStoredSkin(), readStoredTheme()]).toEqual(['orbit', 'dark']);
    skin.select('coast');
    mode.select('light');
    expect([readStoredSkin(), readStoredTheme()]).toEqual(['coast', 'light']);
    expect(Object.fromEntries(saved)).toEqual({ 'relvo.skin': 'coast', 'relvo.theme': 'light' });
  });

  it('follows other tabs after a local selection and unsubscribes on unmount', () => {
    const storage = new Map<string, string>();
    const browser = Object.assign(new EventTarget(), {
      localStorage: { getItem: storage.get.bind(storage), setItem: storage.set.bind(storage) },
    });
    vi.stubGlobal('window', browser);
    vi.stubGlobal('localStorage', browser.localStorage);
    const skin = appearancePreference('relvo.skin', parseSkin);
    const update = vi.fn(() => skin.read());
    const stop = skin.subscribe(update);
    const changed = (key: string | null) =>
      browser.dispatchEvent(Object.assign(new Event('storage'), { key, storageArea: browser.localStorage }));
    skin.select('coast');
    changed('relvo.theme');
    expect(update).toHaveBeenCalledOnce();
    storage.set('relvo.skin', 'orbit');
    changed('relvo.skin');
    expect(update).toHaveLastReturnedWith('orbit');
    storage.clear();
    changed(null);
    expect(update).toHaveLastReturnedWith('studio');
    stop();
    changed('relvo.skin');
    expect(update).toHaveBeenCalledTimes(3);
  });

  it('can switch back to Studio in the current page when storage is blocked', () => {
    const blocked = () => { throw new Error('Storage blocked'); };
    vi.stubGlobal('localStorage', { getItem: blocked, setItem: blocked });
    const skin = appearancePreference('relvo.skin', parseSkin);
    expect(skin.read()).toBe('studio');
    skin.select('orbit');
    expect(skin.read()).toBe('orbit');
    const updated = vi.fn();
    const unsubscribe = skin.subscribe(updated);
    skin.select('studio');
    expect(updated).toHaveBeenCalledOnce();
    expect(skin.read()).toBe('studio');
    unsubscribe();
    skin.select('flux');
    expect(updated).toHaveBeenCalledOnce();
    expect(skin.read()).toBe('flux');
  });
});
