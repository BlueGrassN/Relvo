import type { MeResponse } from './authApi';

// Mirrors security/admin.rs. The server also checks the current site policy.
type Authority = Pick<MeResponse, 'role' | 'scopes'> | null | undefined;

export function canManageSecurity(me: Authority): boolean {
  return me?.role === 'super_admin' || (Array.isArray(me?.scopes) && me.scopes.includes('system.admin'));
}

export function homePath(me: MeResponse | null, personal = false): string {
  if (!personal && canManageSecurity(me)) return me?.role === 'super_admin' ? '/dashboard' : '/users';
  return me?.tenant_id ? '/portal' : '/account/security';
}
