import { isApiClientError, type ClientErrorCode } from '../../api/client';
import { apiRequest } from '../../api/request';
import type { components } from '../../api/generated';

/**
 * Auth wire adapter — the ONLY file in this feature that names wire
 * fields/paths. Pages and hooks consume the typed helpers below so a
 * later `generated.ts` regeneration only rewrites this seam.
 *
 * Contract sources (landed): `crates/relvo-panel-core/src/dto/auth.rs`
 * (`LoginRequest {email, password}`, `MeResponse {user_id, role,
 * tenant_id?, scopes, auth_method}`, empty `LogoutRequest`) and
 * `routes/auth.rs` (`POST /auth/login|logout`, `GET /auth/me`,
 * `GET /capabilities`). `src/api/generated.ts` currently types the
 * capabilities body but leaves login/me bodies untyped
 * (`content?: never`). The shared request adapter handles the wire cast.
 *
 * First-setup: there is deliberately NO init/bootstrap REST endpoint
 * (`dto/auth.rs` header; bootstrap is CLI-only in
 * `services/auth.rs`). Do not invent one here — see `SetupPage.tsx`.
 */

/** Mirror of backend `LoginRequest` (`dto/auth.rs:22`). */
export interface LoginRequest {
  email: string;
  password: string;
}

/** Mirror of backend `MeResponse` (`dto/auth.rs:47`), field-for-field. */
export interface MeResponse {
  user_id: string;
  role: string;
  tenant_id?: string | null;
  scopes: string[];
  auth_method: string;
}

/** Backend `CapabilitiesResponse` (`dto/envelope.rs`), re-exported from generated types. */
export type CapabilitiesResponse = components['schemas']['CapabilitiesResponse'];

/** Existing role-based quota and diagnostic widgets. Site policy uses canManageSecurity. */
export const ADMIN_ROLES: ReadonlySet<string> = new Set(['super_admin', 'admin']);

/** `POST /auth/login` — sets httpOnly session + readable CSRF cookies server-side. */
export function loginRequest(input: LoginRequest): Promise<MeResponse> {
  return apiRequest('POST', '/api/v1/auth/login', { body: input });
}

/** `POST /auth/logout` — empty body; revokes the session cookie server-side. */
export function logoutRequest(): Promise<unknown> {
  return apiRequest('POST', '/api/v1/auth/logout', { body: {} });
}

/** `GET /auth/me` — 401 (typed `UNAUTHORIZED`) when unauthenticated. */
export function fetchMe(): Promise<MeResponse> {
  return apiRequest('GET', '/api/v1/auth/me');
}

/** `GET /capabilities` — public-but-personalized; callers fail closed on error. */
export function fetchCapabilities(): Promise<CapabilitiesResponse> {
  return apiRequest('GET', '/api/v1/capabilities');
}

/* ------------------------------------------------------------------ */
/* Pure helpers (unit-tested, no DOM/network)                          */
/* ------------------------------------------------------------------ */

/**
 * Accept only same-app absolute paths as post-login return targets.
 * Rejects protocol-relative/absolute URLs, backslash tricks, and
 * `/login` loops; anything else falls back to {@link DEFAULT_RETURN_PATH}.
 */
export function sanitizeReturnPath(value: unknown): string {
  if (typeof value !== 'string') return DEFAULT_RETURN_PATH;
  const path = value.trim();
  if (
    !path.startsWith('/') ||
    path.startsWith('//') ||
    path.includes('\\') ||
    path === '/login' ||
    path.startsWith('/login?') ||
    path.startsWith('/login/')
  ) {
    return DEFAULT_RETURN_PATH;
  }
  return path;
}

export const DEFAULT_RETURN_PATH = '/';

/** Localized message key for a typed client error code (common namespace unless noted). */
export interface ErrorMessageKey {
  ns: 'common' | 'auth';
  key: string;
}

const COMMON_ERROR_KEYS: Partial<Record<ClientErrorCode, string>> = {
  FORBIDDEN: 'errors.forbidden',
  NOT_FOUND: 'errors.notFound',
  BAD_REQUEST: 'errors.badRequest',
  CONFLICT: 'errors.conflict',
  RATE_LIMITED: 'errors.rateLimited',
  VALIDATION_FAILED: 'errors.validation',
  INTERNAL_ERROR: 'errors.internalError',
  NETWORK_ERROR: 'errors.network',
  UNAUTHORIZED: 'errors.unauthorized',
};

/**
 * Map an error to a localized key. The server's English `message` is
 * never surfaced as primary copy; unknown codes fall back to generic.
 */
export function errorMessageKey(error: unknown): ErrorMessageKey {
  if (!isApiClientError(error)) return { ns: 'common', key: 'errors.generic' };
  return { ns: 'common', key: COMMON_ERROR_KEYS[error.code] ?? 'errors.generic' };
}

/** Login-page mapping: 401 means bad credentials, not a session expiry. */
export function loginErrorMessageKey(error: unknown): ErrorMessageKey {
  if (isApiClientError(error)) {
    if (error.code === 'UNAUTHORIZED') return { ns: 'auth', key: 'login.invalidCredentials' };
    if (error.code === 'RATE_LIMITED') return { ns: 'auth', key: 'login.rateLimited' };
  }
  return errorMessageKey(error);
}

/** True when the error is a typed 401 from any query (session expiry signal). */
export function isUnauthorizedError(error: unknown): boolean {
  return isApiClientError(error) && (error.code === 'UNAUTHORIZED' || error.status === 401);
}
