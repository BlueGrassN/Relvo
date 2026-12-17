import { appearancePreference } from './appearancePreference';

export const SKINS = ['coast', 'orbit', 'studio', 'grid', 'flux'] as const;
export type Skin = typeof SKINS[number];
export const DEFAULT_SKIN: Skin = 'studio';
export const SKIN_ATTRIBUTE = 'data-relvo-skin';
export const SKIN_STORAGE_KEY = 'relvo.skin';

export function parseSkin(value?: string | null): Skin {
  return SKINS.find(skin => skin === value) ?? DEFAULT_SKIN;
}

export const skinPreference = appearancePreference(SKIN_STORAGE_KEY, parseSkin);
export const readStoredSkin = skinPreference.read;
