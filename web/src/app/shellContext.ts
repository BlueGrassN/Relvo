import { createContext, useContext } from 'react';
import { canManageSecurity } from '../features/auth/access';
import type { RelvoNavItem } from './plugins';
import type { ThemeMode } from './theme';

export type ViewMode = 'admin' | 'portal';

/**
 * Features register commands in the Ctrl/Cmd+K palette.
 * `label` is pre-localized by the registrant; `labelKey` (with the
 * registrant's `labelNs`) is resolved by the palette instead.
 * Exactly one of `path` / `run` navigates or acts on select.
 */
export interface PaletteCommand {
  id: string;
  label?: string;
  labelKey?: string;
  labelNs?: string;
  /** Extra match text (e.g. port/target/remark/username for entity search). */
  keywords?: readonly string[];
  path?: string;
  run?: () => void;
}

export interface ShellContextValue {
  pluginPages?: readonly RelvoNavItem[];
  viewMode: ViewMode;
  setViewMode: (mode: ViewMode) => void;
  theme: ThemeMode;
  toggleTheme: () => void;
  paletteOpen: boolean;
  setPaletteOpen: (open: boolean) => void;
  /** Register a feature command; returns an unregister function. */
  registerPaletteCommand: (command: PaletteCommand) => () => void;
}

export const ShellContext = createContext<ShellContextValue | null>(null);

export function useShellContext(): ShellContextValue {
  const ctx = useContext(ShellContext);
  if (!ctx) throw new Error('useShellContext must be used inside <AppShell>');
  return ctx;
}

/** Base nav ids visible in the portal perspective (minimal self-service). */
export const PORTAL_BASE_NAV_IDS: ReadonlySet<string> = new Set([
  'dashboard',
  'status',
  'diag',
]);

// The portal home is reached via the switcher. Other self-service plugins
// can serve both views (e.g. operator and member actions on the same page).
export function filterNavByView(
  items: readonly RelvoNavItem[],
  viewMode: ViewMode,
  baseNavIds: ReadonlySet<string>,
): RelvoNavItem[] {
  if (viewMode === 'admin') return items.filter((item) => item.path !== '/portal');
  const personal = items.filter((item) => !baseNavIds.has(item.id) && item.group === 'portal');
  const common = items.filter((item) => baseNavIds.has(item.id) && PORTAL_BASE_NAV_IDS.has(item.id));
  return [...personal, ...common];
}

export function viewModeForRole(role: string | undefined, scopes: string[] = []): ViewMode {
  return canManageSecurity({ role: role ?? '', scopes }) ? 'admin' : 'portal';
}

/** Case-insensitive substring match over candidate texts (empty query matches all). */
export function matchesPaletteQuery(
  query: string,
  texts: readonly (string | undefined)[],
): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return texts.some((text) => text?.toLowerCase().includes(needle));
}

/**
 * Match registered commands by label, translation key or keyword.
 * Features can include ports, targets, remarks and usernames in
 * `keywords` so users can search by those values.
 */
export function filterPaletteCommands(
  commands: readonly PaletteCommand[],
  query: string,
): PaletteCommand[] {
  return commands.filter((command) =>
    matchesPaletteQuery(query, [command.label, command.labelKey, ...(command.keywords ?? [])]),
  );
}
