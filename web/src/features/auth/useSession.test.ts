import { describe, expect, it, vi } from 'vitest';

/**
 * Session-derivation tests. React Query retains cached `data` across
 * a failed refetch, so these cases pin the expiry semantics: a 401
 * refetch must flip a cached session to unauthenticated/expired
 * (AuthGuard then redirects), while non-401 failures must not
 * collapse a live session or masquerade as unauthenticated at boot.
 * Boot is stubbed virtually (see authApi.test.ts) so the REAL
 * `ApiClientError`/`isUnauthorizedError` path is exercised.
 */
const bootStub = vi.hoisted(() => ({
  getBootConfig: () => ({
    secretBasePath: '',
    apiBasePath: '/api/v1',
    siteTitle: 'Relvo Console',
    defaultLocale: 'zh' as const,
  }),
  normalizeApiBasePath: (value: string) => value,
  resolveBaseHref: (subPath = '') => subPath || '/',
}));
// @ts-expect-error -- vitest 5 types omit the runtime-supported `{ virtual: true }` option; literal vi.mock call is required for hoisting.
vi.mock('@/lib/boot', () => bootStub, { virtual: true });

import { ApiClientError } from '../../api/client';
import type { MeResponse } from './authApi';
import { deriveSessionStatus } from './useSession';

const ME: MeResponse = {
  user_id: 'user-1',
  role: 'super_admin',
  scopes: [],
  auth_method: 'session',
};

const err401 = new ApiClientError({
  code: 'UNAUTHORIZED',
  message: 'Authentication required',
  status: 401,
});
const err500 = new ApiClientError({
  code: 'INTERNAL_ERROR',
  message: 'boom',
  status: 500,
});
const errNetwork = new ApiClientError({
  code: 'NETWORK_ERROR',
  message: 'Network request failed',
  status: 0,
});

describe('deriveSessionStatus', () => {
  it('pending boot is loading', () => {
    expect(
      deriveSessionStatus({ data: undefined, isPending: true, isError: false, error: null }),
    ).toEqual({ status: 'loading', authenticated: false, sessionExpired: false });
  });

  it('cached me without error is authenticated', () => {
    expect(
      deriveSessionStatus({ data: ME, isPending: false, isError: false, error: null }),
    ).toEqual({ status: 'authenticated', authenticated: true, sessionExpired: false });
  });

  it('cached me + refetch 401 expires the session (guard redirects)', () => {
    expect(
      deriveSessionStatus({ data: ME, isPending: false, isError: true, error: err401 }),
    ).toEqual({ status: 'unauthenticated', authenticated: false, sessionExpired: true });
  });

  it('cached me + non-401 refetch error stays authenticated', () => {
    expect(
      deriveSessionStatus({ data: ME, isPending: false, isError: true, error: err500 }),
    ).toEqual({ status: 'authenticated', authenticated: true, sessionExpired: false });
    expect(
      deriveSessionStatus({ data: ME, isPending: false, isError: true, error: errNetwork }),
    ).toEqual({ status: 'authenticated', authenticated: true, sessionExpired: false });
  });

  it('boot 401 without data is unauthenticated (silent first visit)', () => {
    expect(
      deriveSessionStatus({ data: undefined, isPending: false, isError: true, error: err401 }),
    ).toEqual({ status: 'unauthenticated', authenticated: false, sessionExpired: true });
  });

  it('boot non-401 error is distinguishable: status error, not unauthenticated', () => {
    expect(
      deriveSessionStatus({ data: undefined, isPending: false, isError: true, error: err500 }),
    ).toEqual({ status: 'error', authenticated: false, sessionExpired: false });
    expect(
      deriveSessionStatus({
        data: undefined,
        isPending: false,
        isError: true,
        error: errNetwork,
      }),
    ).toEqual({ status: 'error', authenticated: false, sessionExpired: false });
  });
});
