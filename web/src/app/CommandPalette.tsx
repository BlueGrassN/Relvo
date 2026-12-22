import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { Command } from 'cmdk';
import { ArrowDown, ArrowUp, ArrowUpRight, CornerDownLeft, LogOut, Moon, Search, Sun, Zap } from 'lucide-react';
import { Kbd } from '../components/ui/kbd';
import { useRuleSearch } from './useRuleSearch';
import { useSession } from '../features/auth/useSession';
import type { RelvoNavItem } from './plugins';
import { ShellDialog } from './ShellDialog';
import { filterPaletteCommands, useShellContext, type PaletteCommand } from './shellContext';

export interface CommandPaletteProps {
  navItems: readonly RelvoNavItem[];
  extraCommands: readonly PaletteCommand[];
}

export const PALETTE_DEBOUNCE_MS = 150;

/** Mounted while open so a fresh shortcut never uses a previous search. */
export function CommandPalette({ navItems, extraCommands }: CommandPaletteProps) {
  const { t } = useTranslation('common');
  const { setPaletteOpen, viewMode, theme, toggleTheme } = useShellContext();
  const { logout } = useSession();
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [selection, setSelection] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQuery(query), PALETTE_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [query]);

  const navCommands = useMemo<PaletteCommand[]>(() =>
    [...navItems, { id: 'account', labelKey: 'nav.account', path: '/account/security' }].map((item) => ({
      id: `nav:${item.id}`,
      label: t(item.labelKey),
      keywords: item.id === 'account' ? [item.path, t('command.accountTerms')] : [item.path],
      path: item.path,
    })), [navItems, t]);

  const actions = useMemo<PaletteCommand[]>(() => [
    ...(navItems.some(item => item.id === 'routes') && !extraCommands.some(cmd => cmd.id === 'routes.create') ? [
      { id: 'new.route', label: t('command.newRoute'), keywords: [t('command.routeTerms')], path: '/routes?create=1' },
    ] : []),
    ...(navItems.some(item => item.id === 'nodes') && !extraCommands.some(cmd => cmd.id === 'nodes.create') ? [
      { id: 'new.node', label: t('command.newNode'), keywords: [t('command.nodeTerms')], path: '/nodes?create=1' },
    ] : []),
    ...(navItems.some((item) => item.id === 'users') ? [
      { id: 'users.create', label: t('settings:settings.accountSecurity.registerTitle'),
        keywords: [t('command.userTerms')], path: '/users?new=account' },
      { id: 'users.invite', label: t('settings:settings.accountSecurity.createInvite'),
        keywords: [t('command.inviteTerms')], path: '/users?new=invite' },
    ] : []),
    ...extraCommands.filter(command => !command.path || !navItems.some(item => item.path === command.path))
      .map((command) => ({
      ...command,
      label: command.label ?? (command.labelKey
        ? t(command.labelKey, { ns: command.labelNs ?? 'common' })
        : command.id),
    })),
    {
      id: 'action:theme',
      label: t(theme === 'dark' ? 'theme.light' : 'theme.dark'),
      keywords: [t('theme.toggle')],
      run: toggleTheme,
    },
    {
      id: 'action:logout',
      label: t('logout', { ns: 'auth' }),
      run: () => void logout().then(() => void navigate('/login', { replace: true })),
    },
  ], [extraCommands, navItems, t, logout, navigate, theme, toggleTheme]);

  const close = () => setPaletteOpen(false);
  const choose = (command: PaletteCommand) => {
    close();
    if (command.path) void navigate(command.path, { state: { viewMode } });
    else command.run?.();
  };
  const rules = useRuleSearch(debouncedQuery, viewMode === 'admin' && query === debouncedQuery
    && navItems.some(item => item.path === '/routes'));
  const matching = new Set(rules.commands.map(command => command.id));
  const sections = [
    { title: t('command.headingNavigation'), commands: filterPaletteCommands(navCommands, debouncedQuery) },
    { title: t('command.headingRules'), commands: rules.commands },
    { title: t('command.headingActions'), commands: filterPaletteCommands(actions, debouncedQuery).filter(cmd => !matching.has(cmd.id)) },
  ];

  // A debounced result set may remove cmdk's current selection. Always leave
  // an available command selected so Enter works without another arrow key.
  const active = sections.some(({ commands }) => commands.some(({ id }) => id === selection))
    ? selection
    : sections.find(({ commands }) => commands.length)?.commands[0].id ?? '';

  return (
    <ShellDialog label={t('actions.openPalette')} className="rv-palette" onDismiss={close}>
      <Command
        label={t('command.placeholder')}
        shouldFilter={false}
        value={active}
        onValueChange={setSelection}
        loop
        vimBindings={false}
      >
        <div className="rv-palette-search">
          <Search aria-hidden size={19} />
          <Command.Input
            data-initial-focus
            value={query}
            onValueChange={setQuery}
            placeholder={t('command.placeholder')}
            onKeyDown={(event) => {
              // Never fire a stale selection while the latest query is still pending.
              if (event.key === 'Enter' && (query !== debouncedQuery || rules.loading)) event.stopPropagation();
            }}
          />
          <button type="button" onClick={close} aria-label={t('actions.cancel')}><Kbd>Esc</Kbd></button>
        </div>
        <Command.List aria-busy={query !== debouncedQuery || rules.loading}>
          {rules.loading || rules.error
            ? <p role="status" className="rv-empty">{t(rules.loading ? 'command.searching' : 'command.failed')}</p>
            : <Command.Empty className="rv-empty">{t('command.empty')}</Command.Empty>}
          {sections.map(({ title, commands }) => commands.length > 0 ? (
            <Command.Group key={title} heading={title}>
              {commands.map((command) => {
                const Icon = command.id === 'action:logout' ? LogOut
                  : command.id === 'action:theme' ? theme === 'dark' ? Sun : Moon
                  : navItems.find((item) => `nav:${item.id}` === command.id)?.icon
                    ?? (command.path ? ArrowUpRight : Zap);
                return (
                  <Command.Item
                    key={command.id}
                    value={command.id}
                    onSelect={() => choose(command)}
                  >
                    <Icon className="size-[17px]" />
                    <span className="truncate">{command.label}</span>
                    <CornerDownLeft aria-hidden size={15} />
                  </Command.Item>
                );
              })}
            </Command.Group>
          ) : null)}
        </Command.List>
        <footer className="rv-palette-keys">
          <Kbd><ArrowUp size={12} aria-hidden /></Kbd><Kbd><ArrowDown size={12} aria-hidden /></Kbd>
          <span>{t('command.move')}</span>
          <Kbd><CornerDownLeft size={12} aria-hidden /></Kbd>
          <span>{t('command.choose')}</span>
        </footer>
      </Command>
    </ShellDialog>
  );
}
