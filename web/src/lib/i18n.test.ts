import { describe, expect, it } from 'vitest';
import { LOCALE_STORAGE_KEY, resolveBootLocale } from './i18n';

describe('resolveBootLocale (relvo.locale boot read)', () => {
  it('uses the landed storage key written by SettingsPage', () => {
    expect(LOCALE_STORAGE_KEY).toBe('relvo.locale');
  });

  it('stored zh/en wins over the boot default', () => {
    expect(resolveBootLocale('zh', 'en')).toBe('zh');
    expect(resolveBootLocale('en', 'zh')).toBe('en');
  });

  it('missing stored pref falls back to the validated boot default', () => {
    expect(resolveBootLocale(null, 'en')).toBe('en');
    expect(resolveBootLocale(undefined, 'zh')).toBe('zh');
    expect(resolveBootLocale(null, undefined)).toBe('zh');
  });

  it('invalid stored pref falls back to the boot default (zh/en only)', () => {
    expect(resolveBootLocale('fr', 'en')).toBe('en');
    expect(resolveBootLocale('', 'en')).toBe('en');
    expect(resolveBootLocale('zh-CN', 'zh')).toBe('zh');
    expect(resolveBootLocale('EN', 'zh')).toBe('zh');
  });

  it('invalid boot default falls back to zh', () => {
    expect(resolveBootLocale(null, 'fr')).toBe('zh');
    expect(resolveBootLocale('junk', 'junk')).toBe('zh');
  });
});
