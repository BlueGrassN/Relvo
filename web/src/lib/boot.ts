export interface RelvoBootConfig {
  secretBasePath: string;
  apiBasePath: string;
  siteTitle?: string;
  defaultLocale?: 'zh' | 'en';
}

const DEFAULT_BOOT: RelvoBootConfig = {
  secretBasePath: '',
  apiBasePath: '/api/v1',
  siteTitle: 'Relvo Console',
  defaultLocale: 'zh',
};

let cachedBoot: RelvoBootConfig | null = null;

/**
 * Normalize the API base path: always rooted at `/` (a boot payload that
 * omits the leading slash must not silently produce relative API URLs) and
 * without trailing slashes, so `${secretBasePath}${apiBasePath}` in the API
 * client stays well-formed. An empty value means the site root.
 */
export function normalizeApiBasePath(value: string): string {
  const trimmed = value.trim().replace(/\/+$/, '');
  if (!trimmed) return '/';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

export function getBootConfig(): RelvoBootConfig {
  if (cachedBoot) return cachedBoot;

  const el = document.getElementById('relvo-boot');
  const raw = el?.textContent?.trim() ?? '';
  if (!raw || raw === '__RELVO_BOOT__') {
    cachedBoot = DEFAULT_BOOT;
    return cachedBoot;
  }

  try {
    const parsed = JSON.parse(raw) as Partial<RelvoBootConfig>;
    cachedBoot = {
      secretBasePath: (parsed.secretBasePath ?? '').replace(/\/+$/, ''),
      apiBasePath: normalizeApiBasePath(parsed.apiBasePath ?? DEFAULT_BOOT.apiBasePath),
      siteTitle: parsed.siteTitle ?? DEFAULT_BOOT.siteTitle,
      defaultLocale: parsed.defaultLocale ?? DEFAULT_BOOT.defaultLocale,
    };
  } catch {
    cachedBoot = DEFAULT_BOOT;
  }
  return cachedBoot;
}

export function resolveBaseHref(subPath = ''): string {
  const { secretBasePath } = getBootConfig();
  const normalizedSub = subPath.startsWith('/') ? subPath : `/${subPath}`;
  return `${secretBasePath}${normalizedSub}` || '/';
}
