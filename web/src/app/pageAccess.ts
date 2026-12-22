import { canManageSecurity } from '../features/auth/access';
import type { MeResponse } from '../features/auth/authApi';
import type { RelvoNavItem } from './plugins';

/** Applied to both navigation and route elements, including deep links. */
export function canOpenPage(path: string, me: MeResponse | null, items: readonly RelvoNavItem[]): boolean {
  if (!me?.user_id) return false;
  const operator = me.role === 'super_admin';
  switch (path) {
    case '/account/security':
    case '/status':
      return true;
    case '/dashboard':
      return operator || Boolean(me.tenant_id);
    case '/portal':
      return Boolean(me.tenant_id);
    case '/settings':
    case '/users':
    case '/backup':
      return canManageSecurity(me);
    case '/nodes':
    case '/routes':
    case '/import':
      return operator;
    case '/diag':
      return Array.isArray(me.scopes) && me.scopes.includes('diag:run');
    default: {
      // Unlisted plugin routes default to the administrative console.
      const item = items.find((entry) => entry.path === path);
      if (item?.availableTo && !item.availableTo(me)) return false;
      if (item?.parentId === 'nodes' || item?.parentId === 'routes') return operator;
      return item?.group === 'portal' || canManageSecurity(me);
    }
  }
}
