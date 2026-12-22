import { describe, expect, it } from 'vitest';
import {
  dedupePluginsById,
  groupNavItems,
  hasRequiredCapability,
  mergePlugins,
  type RelvoNavItem,
  type RelvoPlugin,
} from './plugins';

describe('hasRequiredCapability', () => {
  it('allows entries that declare no required capability', () => {
    expect(hasRequiredCapability(undefined)).toBe(true);
    expect(hasRequiredCapability(undefined, [])).toBe(true);
    expect(hasRequiredCapability(undefined, ['nodes.read'])).toBe(true);
  });

  it('denies a required capability that was not granted (fail-closed)', () => {
    expect(hasRequiredCapability('nodes.read')).toBe(false);
    expect(hasRequiredCapability('nodes.read', [])).toBe(false);
    expect(hasRequiredCapability('nodes.read', ['billing.read'])).toBe(false);
  });

  it('allows an exactly granted capability', () => {
    expect(hasRequiredCapability('nodes.read', ['nodes.read'])).toBe(true);
    expect(hasRequiredCapability('nodes.read', ['billing.read', 'nodes.read'])).toBe(true);
  });

  it('matches capability names exactly, not by prefix', () => {
    expect(hasRequiredCapability('nodes.read', ['nodes'])).toBe(false);
    expect(hasRequiredCapability('nodes', ['nodes.read'])).toBe(false);
  });
});

describe('mergePlugins', () => {
  const nav = (id: string, requiredCapability?: string): RelvoNavItem => ({
    id,
    labelKey: `nav.${id}`,
    path: `/${id}`,
    group: 'core',
    ...(requiredCapability ? { requiredCapability } : {}),
  });
  const plugins: RelvoPlugin[] = [
    {
      id: 'open',
      navItems: [nav('dashboard')],
      routes: [{ path: '/dashboard', element: 'dashboard' }],
    },
    {
      id: 'gated',
      navItems: [nav('nodes', 'nodes.read'), nav('billing', 'billing.read')],
      routes: [
        { path: '/nodes', element: 'nodes', requiredCapability: 'nodes.read' },
        { path: '/billing', element: 'billing', requiredCapability: 'billing.read' },
      ],
      routeWizardSlots: [() => null],
      settingsPanels: [() => null],
      accountPanels: [() => null],
    },
  ];

  it('drops capability-gated nav items and routes when nothing is granted', () => {
    const merged = mergePlugins(plugins);
    expect(merged.navItems.map((item) => item.id)).toEqual(['dashboard']);
    expect(merged.routes.map((route) => route.path)).toEqual(['/dashboard']);
  });

  it('keeps only the entries whose capability was granted', () => {
    const merged = mergePlugins(plugins, ['nodes.read']);
    expect(merged.navItems.map((item) => item.id)).toEqual(['dashboard', 'nodes']);
    expect(merged.routes.map((route) => route.path)).toEqual(['/dashboard', '/nodes']);
  });

  it('always merges wizard slots and settings panels regardless of capabilities', () => {
    const merged = mergePlugins(plugins);
    expect(merged.routeWizardSlots).toHaveLength(1);
    expect(merged.settingsPanels).toHaveLength(1);
    expect(merged.accountPanels).toHaveLength(1);
  });

  it('only supplies a target editor that is registered and authorized', () => {
    const extension = { Editor: () => null, validateMultiple: () => ({}), requiredCapability: 'target-editor' };
    const plugins = [{ id: 'custom', routeTargetEditor: extension }];
    expect(mergePlugins([]).routeTargetEditor).toBeUndefined();
    expect(mergePlugins(plugins).routeTargetEditor).toBeUndefined();
    expect(mergePlugins(plugins, ['target-editor']).routeTargetEditor).toBe(extension);
  });

  it('admits a custom path editor by capability and reserves its scheme', () => {
    const extension = {
      scheme: 'custom', requiredCapability: 'path-editor',
      Toggle: () => null, Fields: () => null, Preview: () => null, Summary: () => null,
      formIssue: () => null, inventoryIssue: () => null, billingHops: () => [],
    };
    const plugins = [{ id: 'paths', routePathEditor: extension }];
    expect(mergePlugins([]).routePathEditor).toBeUndefined();
    expect(mergePlugins(plugins).routePathEditor).toBeUndefined();
    const transport = { scheme: 'custom', label: 'Custom', carrier: 'TCP' as const };
    const merged = mergePlugins([...plugins, { id: 'other', routeTransports: [transport] }], ['path-editor']);
    expect(merged.routePathEditor).toBe(extension);
    expect(merged.routeTransports).toEqual([]);
    for (const scheme of ['tls', 'bad/name', 'constructor']) {
      expect(mergePlugins([{ id: 'bad', routePathEditor: { ...extension, scheme } }], ['path-editor']).routePathEditor).toBeUndefined();
    }
  });

  it('keeps transport registration scoped and prevents native overrides', () => {
    const transport = { scheme: 'custom', label: 'Custom', carrier: 'TCP' as const, requiredCapability: 'extra' };
    const routeTransports = [transport, transport, { ...transport, scheme: 'tls' }, { ...transport, scheme: 'a/b' }];
    const plugins = [{ id: 'external', routeTransports }];
    expect(mergePlugins(plugins).routeTransports).toEqual([]);
    expect(mergePlugins(plugins, ['extra']).routeTransports).toEqual([transport]);
  });

  it('handles plugins that omit every optional field', () => {
    expect(mergePlugins([{ id: 'empty' }])).toEqual({
      navItems: [],
      routes: [],
      routeWizardSlots: [],
      routeTransports: [],
      settingsPanels: [],
      accountPanels: [],
    });
  });
});

describe('dedupePluginsById (feature plugin defaults)', () => {
  it('host registration wins over a same-id default, order preserved', () => {
    const hostNodes: RelvoPlugin = { id: 'nodes', routes: [{ path: '/custom-nodes', element: 'x' }] };
    const result = dedupePluginsById([{ id: 'nodes' }, { id: 'routes' }, hostNodes]);
    expect(result.map((p) => p.id)).toEqual(['nodes', 'routes']);
    expect(result[0]).toBe(hostNodes);
  });

  it('keeps distinct plugins untouched and handles empty input', () => {
    const plugins: RelvoPlugin[] = [{ id: 'a' }, { id: 'b' }];
    expect(dedupePluginsById(plugins)).toEqual(plugins);
    expect(dedupePluginsById([])).toEqual([]);
  });
});

describe('groupNavItems', () => {
  it('groups by nav group preserving first-appearance group order', () => {
    const item = (id: string, group: RelvoNavItem['group']): RelvoNavItem => ({
      id,
      labelKey: `nav.${id}`,
      path: `/${id}`,
      group,
    });
    const groups = groupNavItems([
      item('a', 'core'),
      item('b', 'system'),
      item('c', 'core'),
      item('d', 'portal'),
      item('e', 'system'),
    ]);
    expect(groups.map((entry) => entry.group)).toEqual(['core', 'system', 'portal']);
    expect(groups.map((entry) => entry.items.map((entryItem) => entryItem.id))).toEqual([
      ['a', 'c'],
      ['b', 'e'],
      ['d'],
    ]);
  });

  it('returns no groups for no items', () => {
    expect(groupNavItems([])).toEqual([]);
  });
});
