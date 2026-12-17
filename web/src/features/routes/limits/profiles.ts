import { parseUint } from '../routeValidate';

export interface RateProfile {
  name: string;
  bitsPerSecond: string;
}

export const PROFILE_LIMIT = 32;
export const NAME_LIMIT = 48;
const MAX_STORED_CHARS = 16_384;

export function profileKey(userId?: string | null, workspaceId?: string | null): string | null {
  const user = userId?.trim();
  const workspace = workspaceId?.trim();
  return user && workspace && user.length <= 128 && workspace.length <= 128
    ? 'relvo.rateProfiles.bps.' + JSON.stringify([user, workspace])
    : null;
}

export function validName(name: string): boolean {
  return name.length > 0 && name.length <= NAME_LIMIT && name.trim() === name &&
    !/[\p{Cc}\p{Bidi_Control}]/u.test(name);
}

function isProfile(raw: unknown): raw is RateProfile {
  if (typeof raw !== 'object' || !raw || Object.keys(raw).length !== 2) return false;
  const { name, bitsPerSecond } = raw as Partial<RateProfile>;
  return typeof name === 'string' && validName(name) && typeof bitsPerSecond === 'string' &&
    !!parseUint(bitsPerSecond) && String(Number(bitsPerSecond)) === bitsPerSecond;
}

function validProfiles(data: unknown): data is RateProfile[] {
  if (!Array.isArray(data) || data.length > PROFILE_LIMIT || !data.every(isProfile)) return false;
  return new Set(data.map(item => item.name.toLowerCase())).size === data.length;
}

/** Null prevents overwriting an unreadable store or using another account's data. */
export function readProfiles(key: string | null): RateProfile[] | null {
  if (!key) return null;
  try {
    const raw = globalThis.localStorage.getItem(key);
    if (raw === null) return [];
    if (raw.length > MAX_STORED_CHARS) return null;
    const data: unknown = JSON.parse(raw);
    return validProfiles(data) ? data : null;
  } catch {
    return null;
  }
}

export function writeProfiles(key: string, previous: RateProfile[], profiles: RateProfile[]): boolean {
  if (!validProfiles(profiles)) return false;
  try {
    // Don't clobber an edit made in another open dialog since we read the list.
    if (JSON.stringify(readProfiles(key)) !== JSON.stringify(previous)) return false;
    if (profiles.length) globalThis.localStorage.setItem(key, JSON.stringify(profiles));
    else globalThis.localStorage.removeItem(key);
    return true;
  } catch {
    return false;
  }
}
