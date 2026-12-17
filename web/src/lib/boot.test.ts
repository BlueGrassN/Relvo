import { describe, expect, it } from 'vitest';
import { normalizeApiBasePath } from './boot';

describe('normalizeApiBasePath', () => {
  it('maps empty and whitespace-only values to the site root', () => {
    expect(normalizeApiBasePath('')).toBe('/');
    expect(normalizeApiBasePath('   ')).toBe('/');
  });

  it('maps a value of only slashes to the site root', () => {
    expect(normalizeApiBasePath('/')).toBe('/');
    expect(normalizeApiBasePath('///')).toBe('/');
  });

  it('adds a missing leading slash', () => {
    expect(normalizeApiBasePath('api/v1')).toBe('/api/v1');
  });

  it('strips trailing slashes from a rooted path', () => {
    expect(normalizeApiBasePath('/api/v1/')).toBe('/api/v1');
    expect(normalizeApiBasePath('/api/v1///')).toBe('/api/v1');
  });

  it('trims surrounding whitespace before normalizing', () => {
    expect(normalizeApiBasePath('  /api/v1/  ')).toBe('/api/v1');
    expect(normalizeApiBasePath('  api/v1 ')).toBe('/api/v1');
  });

  it('is idempotent for already-normalized paths', () => {
    expect(normalizeApiBasePath(normalizeApiBasePath('/api/v1/'))).toBe('/api/v1');
    expect(normalizeApiBasePath(normalizeApiBasePath('api/v1'))).toBe('/api/v1');
  });

  it('keeps interior slashes untouched', () => {
    expect(normalizeApiBasePath('/secret/api/v1')).toBe('/secret/api/v1');
  });
});
