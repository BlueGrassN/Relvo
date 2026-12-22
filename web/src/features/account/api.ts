import { apiRequest, getWithQuery } from '../../api/request';

/**
 * Account wire adapter — the ONLY file in this feature that
 * names account wire paths (`authApi.ts`/`routesApi.ts` seam
 * precedent; CSRF/session handling is the shared `apiClient`'s,
 * identical to every other feature api).
 *
 * Contract sources (landed): `crates/relvo-panel-core/src/routes/
 * sessions.rs` + `routes/sessions/admin.rs` (sessions, invites,
 * security settings), `security/register_route.rs` (register),
 * `security/settings.rs` + `security/settings_patch.rs`
 * (settings DTOs). Paths are already in `generated.ts`; request/
 * response shapes mirror the handler DTOs field-for-field.
 *
 * Dispositions (verified — nothing invented):
 * - No `/users` CRUD paths exist in `generated.ts`, so there is
 *   no user directory. User management uses registration, invites
 *   and session administration by ID.
 * - No self-service password-change endpoint exists, so the
 *   account surface renders no password form.
 * - Invite plaintext (`code`) is returned exactly once by the
 *   create call and is never listed again server-side.
 */

export type RegistrationMode = 'admin_only' | 'invite_only' | 'open';

/** Mirror of backend `SessionResponse` (`routes/sessions.rs`). */
export interface SessionResponse {
  id: string;
  user_id: string;
  role: string;
  tenant_id?: string | null;
  auth_method: string;
  created_at: string;
  expires_at: string;
}

/** `POST /auth/sessions/revoke-all` result (`{revoked_count}`). */
export interface RevokeAllResponse {
  revoked_count: number;
}

/** Mirror of backend `SecuritySettings` (`security/settings.rs`); non-secret alert routing only. */
export interface SecuritySettings {
  registration_mode: RegistrationMode;
  invite_ttl_hours: number;
  alert_tg_enabled: boolean;
  alert_tg_chat_id?: string | null;
  alert_tg_api_base?: string | null;
  alert_webhook_enabled: boolean;
  alert_webhook_url?: string | null;
  alert_smtp_enabled: boolean;
  alert_smtp_host?: string | null;
  alert_smtp_port: number;
  alert_smtp_from?: string | null;
  alert_smtp_to?: string | null;
}

/** Mirror of backend `SecuritySettingsPatch` (`security/settings_patch.rs`): all optional; explicit `null` clears a string. */
export type SecuritySettingsPatch = Partial<SecuritySettings>;

/** One invite row from `GET /auth/invites` (the data envelope nests `{items}`; never carries the code). */
export interface InviteRecord {
  id: string;
  created_by: string;
  used_by?: string | null;
  expires_at: string | null;
  created_at: string;
  used_at?: string | null;
}

/** `POST /auth/invites` result — `code` plaintext shown exactly once. */
export interface InviteCreateResponse {
  id: string;
  code: string;
  expires_at: string | null;
}

/** Mirror of backend `RegisterRequest` (`security/register_route.rs`); password/`invite_code` are write-only. */
export interface RegisterRequest {
  email: string;
  password: string;
  invite_code?: string;
}

/** `POST /auth/register` result (201; no session cookie is set — the user logs in normally). */
export interface RegisterResponse {
  user_id: string;
  workspace_id: string;
  email: string;
}

const enc = encodeURIComponent;

/** `GET /api/v1/auth/sessions` — the subject's sessions (admins may pass another `user_id`; server enforces). */
export function listSessions(userId: string, limit: number, offset: number): Promise<SessionResponse[]> {
  return getWithQuery('/api/v1/auth/sessions', { user_id: userId, limit, offset });
}

/** `DELETE /api/v1/auth/sessions/{id}` — revoke one session. */
export function revokeSession(id: string): Promise<unknown> {
  return apiRequest('DELETE', `/api/v1/auth/sessions/${enc(id)}`, undefined);
}

/** `POST /api/v1/auth/sessions/revoke-all` — revoke every session for `userId` (including the current one). */
export function revokeAllSessions(userId: string): Promise<RevokeAllResponse> {
  return apiRequest('POST', '/api/v1/auth/sessions/revoke-all', { body: { user_id: userId } });
}

export type AlertTestChannel = 'telegram' | 'webhook' | 'smtp';
const alertStatuses = ['accepted', 'disabled', 'unavailable', 'failed'] as const;
type AlertTestStatus = typeof alertStatuses[number];

export async function testAlertChannel(channel: AlertTestChannel): Promise<AlertTestStatus> {
  const data = await apiRequest<{ channel: AlertTestChannel; status: AlertTestStatus; audit_id: string }>(
    'POST', '/api/v1/auth/alerts/test', { body: { channel } },
  );
  if (data?.channel !== channel || !alertStatuses.includes(data.status) || !data.audit_id) {
    throw new Error('Invalid alert test response');
  }
  return data.status;
}

/** `GET /api/v1/auth/security-settings` (security-admin; server enforces). */
export function getSecuritySettings(): Promise<SecuritySettings> {
  return apiRequest('GET', '/api/v1/auth/security-settings', undefined);
}

/** `PUT /api/v1/auth/security-settings` (security-admin; server enforces). */
export function updateSecuritySettings(patch: SecuritySettingsPatch): Promise<SecuritySettings> {
  return apiRequest('PUT', '/api/v1/auth/security-settings', { body: patch });
}

/** `GET /api/v1/auth/invites` (security-admin) — unwraps the handler's `{items}` nesting to a bare list. */
export async function listInvites(limit: number, offset: number): Promise<InviteRecord[]> {
  const data = await getWithQuery<{ items: InviteRecord[] }>('/api/v1/auth/invites', { limit, offset });
  if (!Array.isArray(data?.items)) throw new Error('Invalid invitation list');
  return data.items;
}

/** `POST /api/v1/auth/invites` (security-admin) — creates an invite; returns the one-time plaintext `code`. */
export function createInvite(): Promise<InviteCreateResponse> {
  return apiRequest('POST', '/api/v1/auth/invites', { body: {} });
}

/** `DELETE /api/v1/auth/invites/{id}` (security-admin) — revoke an unused invite. */
export function revokeInvite(id: string): Promise<unknown> {
  return apiRequest('DELETE', `/api/v1/auth/invites/${enc(id)}`, undefined);
}

/** `POST /api/v1/auth/register` — create an account per the current registration mode (no auto-login). */
export function registerAccount(input: RegisterRequest): Promise<RegisterResponse> {
  return apiRequest('POST', '/api/v1/auth/register', { body: input });
}
