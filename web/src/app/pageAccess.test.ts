import { describe, expect, it } from 'vitest';
import { homePath } from '../features/auth/access';
import type { MeResponse } from '../features/auth/authApi';
import { canOpenPage } from './pageAccess';
import type { RelvoNavItem } from './plugins';

const items: RelvoNavItem[] = [
  { id: 'member', group: 'portal', path: '/personal', labelKey: 'a' },
  { id: 'pairing', group: 'core', path: '/peer-links', labelKey: 'pair', parentId: 'nodes' },
  { id: 'operator', group: 'system', path: '/site', labelKey: 'b' },
];
const user: MeResponse = {
  user_id: 'signed-in', tenant_id: 'workspace', role: 'user', auth_method: 'cookie-session',
  scopes: ['diag:run', 'nodes.read', 'routes.read'],
};

describe('role-aware shell', () => {
  it('only offers personal and scoped diagnostics links to members', () => {
    for (const path of ['/dashboard', '/account/security', '/portal', '/personal', '/status', '/diag']) {
      expect(canOpenPage(path, user, items)).toBe(true);
    }
    for (const path of ['/users', '/settings', '/nodes', '/routes', '/import', '/backup', '/site', '/unknown']) {
      expect(canOpenPage(path, user, items)).toBe(false);
    }
    expect(canOpenPage('/diag', { ...user, scopes: [] }, items)).toBe(false);
    expect(homePath(user)).toBe('/portal');
  });

  it('distinguishes security administration from privileged network operations', () => {
    const scoped = { ...user, scopes: ['system.admin'] };
    const operator = { ...user, role: 'super_admin', scopes: [] };
    for (const path of ['/users', '/settings', '/backup', '/site']) {
      expect(canOpenPage(path, scoped, items)).toBe(true);
      expect(canOpenPage(path, operator, items)).toBe(true);
      expect(canOpenPage(path, { ...user, role: 'admin', scopes: ['users.manage'] }, items)).toBe(false);
    }
    for (const path of ['/nodes', '/routes', '/import', '/peer-links']) {
      expect(canOpenPage(path, scoped, items)).toBe(false);
      expect(canOpenPage(path, operator, items)).toBe(true);
    }
    expect(homePath(scoped)).toBe('/users');
    expect(homePath(operator)).toBe('/dashboard');
    expect(homePath(operator, true)).toBe('/portal');
  });

  it('keeps tenantless users away from unscoped workspace reads', () => {
    const tenantless = { ...user, tenant_id: null };
    expect(homePath(tenantless)).toBe('/account/security');
    expect(canOpenPage('/dashboard', tenantless, items)).toBe(false);
    expect(canOpenPage('/portal', tenantless, items)).toBe(false);
  });
});
