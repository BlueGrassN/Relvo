import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { profileKey, readProfiles, writeProfiles, PROFILE_LIMIT } from './profiles';

const key = profileKey('user', 'one')!;
const entry = { name: 'Video', bitsPerSecond: '311256' };
const data = new Map<string, string>();
const storage = {
  getItem: (k: string) => data.get(k) ?? null,
  setItem: (k: string, v: string) => data.set(k, v),
  removeItem: (k: string) => data.delete(k),
};

beforeEach(() => {
  data.clear();
  vi.stubGlobal('localStorage', storage);
});

afterEach(() => vi.unstubAllGlobals());

describe('local speed profiles', () => {
  it('isolates accounts and workspaces and never falls back to a shared key', () => {
    expect(profileKey('', 'one')).toBeNull();
    expect(profileKey('user', ' ')).toBeNull();
    expect(profileKey('a:b', 'c')).not.toBe(profileKey('a', 'b:c'));
    expect(writeProfiles(key, [], [entry])).toBe(true);
    expect(readProfiles(key)).toEqual([entry]);
    expect(readProfiles(profileKey('user', 'two'))).toEqual([]);
    expect(readProfiles(profileKey('other', 'one'))).toEqual([]);
    expect(readProfiles(null)).toBeNull();
    expect(writeProfiles(key, [entry], [])).toBe(true);
    expect(data.size).toBe(0);
  });

  it.each([
    'bad json', '{}', ' '.repeat(17_000), '[null]',
    JSON.stringify([entry, { ...entry, name: 'video' }]),
    JSON.stringify(Array.from({ length: PROFILE_LIMIT + 1 }, (_, i) => ({ ...entry, name: String(i) }))),
    ...['0', '01', '-1', '2.2', '9007199254740992', null, 12345].map(bitsPerSecond => JSON.stringify([{ ...entry, bitsPerSecond }])),
    ...['', ' ', 'a'.repeat(49), 'a\nline', 'a\u202edb'].map(name => JSON.stringify([{ ...entry, name }])),
    JSON.stringify([{ ...entry, accidentalExtra: 'unrelated' }]),
  ])('refuses malformed data and leaves storage untouched (#%#)', raw => {
    data.set(key, raw);
    expect(readProfiles(key)).toBeNull();
    expect(writeProfiles(key, [], [entry])).toBe(false);
    expect(data.get(key)).toBe(raw);
  });

  it('refuses stale writes when a different tab updated the profiles', () => {
    expect(writeProfiles(key, [], [entry])).toBe(true);
    expect(writeProfiles(key, [], [{ ...entry, name: 'Audio' }])).toBe(false);
    expect(readProfiles(key)).toEqual([entry]);
  });

  it('fails safely in private browsing and when the browser quota is exhausted', () => {
    vi.stubGlobal('localStorage', { ...storage, setItem() { throw new Error('full'); } });
    expect(writeProfiles(key, [], [entry])).toBe(false);
    vi.stubGlobal('localStorage', { getItem() { throw new Error('blocked'); } });
    expect(readProfiles(key)).toBeNull();
    expect(writeProfiles(key, [], [entry])).toBe(false);
  });
});
