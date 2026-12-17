import { describe, expect, it } from 'vitest';
import type { RelvoNavItem } from './plugins';
import { filterNavByView, viewModeForRole } from './shellContext';

const BASE_IDS = new Set(['dashboard', 'routes', 'nodes', 'status', 'settings']);
const ITEMS: RelvoNavItem[] = [
  { id: 'dashboard', labelKey: 'nav.dashboard', path: '/dashboard', group: 'core' },
  { id: 'routes', labelKey: 'nav.routes', path: '/routes', group: 'core' },
  { id: 'nodes', labelKey: 'nav.nodes', path: '/nodes', group: 'core' },
  { id: 'status', labelKey: 'nav.status', path: '/status', group: 'operations' },
  { id: 'settings', labelKey: 'nav.settings', path: '/settings', group: 'system' },
  { id: 'my-routes', labelKey: 'x.myRoutes', path: '/portal/routes', group: 'portal' },
  { id: 'billing', labelKey: 'x.billing', path: '/billing', group: 'system' },
];

describe('filterNavByView', () => {
  it('admin sees everything (capability filtering already applied upstream)', () => {
    expect(filterNavByView(ITEMS, 'admin', BASE_IDS).map((i) => i.id)).toEqual([
      'dashboard',
      'routes',
      'nodes',
      'status',
      'settings',
      'my-routes',
      'billing',
    ]);
  });

  it('portal sees only minimal base surfaces plus portal-group plugin items', () => {
    expect(filterNavByView(ITEMS, 'portal', BASE_IDS).map((i) => i.id)).toEqual([
      'my-routes',
      'dashboard',
      'status',
    ]);
  });
});

describe('viewModeForRole', () => {
  it('defaults admins to the admin perspective and everyone else to portal', () => {
    expect(viewModeForRole('super_admin')).toBe('admin');
    expect(viewModeForRole('admin')).toBe('portal');
    expect(viewModeForRole('user', ['system.admin'])).toBe('admin');
    expect(viewModeForRole('user')).toBe('portal');
    expect(viewModeForRole(undefined)).toBe('portal');
  });
});
