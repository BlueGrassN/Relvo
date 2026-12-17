import { beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Wire-shape tests for the auth adapter seam. The landed client
 * module imports `@/lib/boot`, which the node-env vitest config
 * (no `@` alias; config is outside this card's allowlist) cannot
 * resolve — so boot is replaced with a virtual stub and ONLY the
 * `apiClient` singleton is doubled with a faithful openapi-fetch
 * shape (`{data, error, response}`). `unwrapApiData`,
 * `ApiClientError`, and `isApiClientError` are the REAL landed
 * implementations, so URL/body/envelope/error assertions exercise
 * the production path end to end.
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

interface RecordedCall {
  method: 'GET' | 'POST';
  url: string;
  init?: { body?: unknown };
}

type StubResult =
  | { data: unknown; error?: undefined; status?: number }
  | { data?: undefined; error: unknown; status: number };

const wire = vi.hoisted(() => ({
  calls: [] as RecordedCall[],
  handler: null as ((call: RecordedCall) => StubResult) | null,
}));

vi.mock('../../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../api/client')>();
  const respond = (result: StubResult) => ({
    data: result.data,
    error: result.error,
    response: new Response(JSON.stringify(result.data ?? result.error ?? {}), {
      status: result.status ?? (result.error ? 500 : 200),
    }),
  });
  const record =
    (method: 'GET' | 'POST') =>
    (url: string, init?: { body?: unknown }) => {
      const call: RecordedCall = init === undefined ? { method, url } : { method, url, init };
      wire.calls.push(call);
      try {
        if (wire.handler === null) throw new Error('wire handler not installed');
        return Promise.resolve(respond(wire.handler(call)));
      } catch (cause) {
        return Promise.reject(cause);
      }
    };
  return {
    ...actual,
    apiClient: { GET: record('GET'), POST: record('POST') },
  };
});

import { ApiClientError } from '../../api/client';
import {
  DEFAULT_RETURN_PATH,
  errorMessageKey,
  fetchCapabilities,
  fetchMe,
  isUnauthorizedError,
  loginErrorMessageKey,
  loginRequest,
  logoutRequest,
  sanitizeReturnPath,
  type MeResponse,
} from './authApi';

const ME: MeResponse = {
  user_id: 'user-1',
  role: 'super_admin',
  tenant_id: null,
  scopes: ['nodes.read'],
  auth_method: 'session',
};

function envelope(data: unknown, status = 200): StubResult {
  return { data: { data, request_id: 'req-test' }, status };
}

function errorBody(status: number, code: string, message = 'server-side English'): StubResult {
  return {
    error: { code, message, params: {}, request_id: `req-${status}` },
    status,
  };
}

beforeEach(() => {
  wire.calls.length = 0;
});

describe('auth wire calls', () => {
  it('login POSTs {email, password} to /api/v1/auth/login and unwraps MeResponse', async () => {
    wire.handler = () => envelope(ME);
    const me = await loginRequest({ email: 'a@b.c', password: 's3cret' });
    expect(me).toEqual(ME);
    expect(wire.calls).toEqual([
      {
        method: 'POST',
        url: '/api/v1/auth/login',
        init: { body: { email: 'a@b.c', password: 's3cret' } },
      },
    ]);
  });

  it('login 401 surfaces a typed ApiClientError (code/status/requestId preserved)', async () => {
    wire.handler = () => errorBody(401, 'UNAUTHORIZED', 'Invalid email or password');
    const failure = await loginRequest({ email: 'a@b.c', password: 'wrong' }).catch(
      (error: unknown) => error,
    );
    expect(failure).toBeInstanceOf(ApiClientError);
    expect(failure).toMatchObject({
      code: 'UNAUTHORIZED',
      status: 401,
      requestId: 'req-401',
    });
    expect(loginErrorMessageKey(failure)).toEqual({
      ns: 'auth',
      key: 'login.invalidCredentials',
    });
  });

  it('fetchMe GETs /api/v1/auth/me and unwraps the envelope', async () => {
    wire.handler = () => envelope(ME);
    await expect(fetchMe()).resolves.toEqual(ME);
    expect(wire.calls).toEqual([{ method: 'GET', url: '/api/v1/auth/me' }]);
  });

  it('fetchMe 401 is detectable via isUnauthorizedError', async () => {
    wire.handler = () => errorBody(401, 'UNAUTHORIZED');
    const failure = await fetchMe().catch((error: unknown) => error);
    expect(isUnauthorizedError(failure)).toBe(true);
  });

  it('fetchMe network failure maps to NETWORK_ERROR status 0', async () => {
    wire.handler = () => {
      throw new Error('socket hangup');
    };
    const failure = await fetchMe().catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiClientError);
    expect(failure).toMatchObject({ code: 'NETWORK_ERROR', status: 0 });
    expect(errorMessageKey(failure)).toEqual({ ns: 'common', key: 'errors.network' });
  });

  it('logout POSTs {} to /api/v1/auth/logout', async () => {
    wire.handler = () => envelope({});
    await expect(logoutRequest()).resolves.toEqual({});
    expect(wire.calls).toEqual([
      { method: 'POST', url: '/api/v1/auth/logout', init: { body: {} } },
    ]);
  });

  it('fetchCapabilities GETs /api/v1/capabilities and unwraps the list', async () => {
    wire.handler = () => envelope({ capabilities: ['nodes.read'] });
    await expect(fetchCapabilities()).resolves.toEqual({ capabilities: ['nodes.read'] });
    expect(wire.calls).toEqual([{ method: 'GET', url: '/api/v1/capabilities' }]);
  });
});

describe('sanitizeReturnPath', () => {
  it('keeps same-app absolute paths', () => {
    expect(sanitizeReturnPath('/nodes?n=1')).toBe('/nodes?n=1');
    expect(sanitizeReturnPath('/routes/abc')).toBe('/routes/abc');
  });

  it('falls back for external, relative, or missing values', () => {
    expect(sanitizeReturnPath('https://evil.example/x')).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath('//evil.example/x')).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath('nodes')).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath('/\\evil.example')).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath(null)).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath(undefined)).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath(42)).toBe(DEFAULT_RETURN_PATH);
  });

  it('rejects login loops', () => {
    expect(sanitizeReturnPath('/login')).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath('/login?reason=expired')).toBe(DEFAULT_RETURN_PATH);
    expect(sanitizeReturnPath('/login/again')).toBe(DEFAULT_RETURN_PATH);
  });
});

function apiError(code: ConstructorParameters<typeof ApiClientError>[0]['code'], status = 400) {
  return new ApiClientError({ code, message: 'server-side English', status });
}

describe('errorMessageKey', () => {
  it('maps known codes to common keys, never the raw server message', () => {
    expect(errorMessageKey(apiError('RATE_LIMITED', 429))).toEqual({
      ns: 'common',
      key: 'errors.rateLimited',
    });
    expect(errorMessageKey(apiError('VALIDATION_FAILED', 422))).toEqual({
      ns: 'common',
      key: 'errors.validation',
    });
    expect(errorMessageKey(apiError('NETWORK_ERROR', 0))).toEqual({
      ns: 'common',
      key: 'errors.network',
    });
  });

  it('falls back to generic for unknown errors and unmapped codes', () => {
    expect(errorMessageKey(new Error('boom'))).toEqual({ ns: 'common', key: 'errors.generic' });
    expect(errorMessageKey(apiError('PRO_FEATURE_REQUIRED', 403))).toEqual({
      ns: 'common',
      key: 'errors.generic',
    });
    expect(errorMessageKey(undefined)).toEqual({ ns: 'common', key: 'errors.generic' });
  });
});

describe('loginErrorMessageKey', () => {
  it('maps 401 to invalid-credentials and 429 to the login rate-limit copy', () => {
    expect(loginErrorMessageKey(apiError('UNAUTHORIZED', 401))).toEqual({
      ns: 'auth',
      key: 'login.invalidCredentials',
    });
    expect(loginErrorMessageKey(apiError('RATE_LIMITED', 429))).toEqual({
      ns: 'auth',
      key: 'login.rateLimited',
    });
  });
});

describe('isUnauthorizedError', () => {
  it('detects typed 401s only', () => {
    expect(isUnauthorizedError(apiError('UNAUTHORIZED', 401))).toBe(true);
    expect(isUnauthorizedError(apiError('FORBIDDEN', 403))).toBe(false);
    expect(isUnauthorizedError(new Error('x'))).toBe(false);
  });
});
