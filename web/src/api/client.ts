import createClient, { type Middleware } from 'openapi-fetch';
import { getBootConfig } from '@/lib/boot';
import type { components, paths } from './generated';

/**
 * Typed client for the panel HTTP API.
 *
 * Transport is `openapi-fetch<paths>` over the generated OpenAPI types
 * (`web/src/api/generated.ts`, regenerated from the CLI-exported
 * `openapi.json` — never hand-edited). This module owns transport
 * concerns only: base URL, session credentials, CSRF echo, envelope
 * unwrap, and error mapping. Features handle navigation and user-facing
 * messages. A 401 raises a typed {@link ApiClientError} without a redirect.
 *
 * Generated paths from `crates/relvo-panel/src/openapi.rs` already
 * include `/api/v1/...`. Setting `baseUrl` to `secretBasePath` alone
 * gives `{secretBasePath}{apiBasePath}/...` with a single API prefix.
 *
 * Error copy: {@link ApiClientError.message} carries the server
 * message for diagnostics only. Features MUST localize from
 * `code` + `details` (frozen error envelope, `error.rs`) rather than
 * rendering the raw message as primary UI copy.
 */

/** JavaScript reads `relvo_csrf` from the non-HttpOnly cookie named by `CSRF_COOKIE_NAME` in `routes/auth/csrf.rs`. */
export const CSRF_COOKIE_NAME = 'relvo_csrf';

/** CSRF echo header from `CSRF_HEADER_NAME` in `routes/auth/csrf.rs`. Header names are case-insensitive. */
export const CSRF_HEADER_NAME = 'x-csrf-token';

/** Methods that mutate state and must echo the CSRF cookie. Source: `crates/relvo-panel-core/src/routes/auth/csrf.rs:11` (safe methods, incl. GET, are exempt). */
const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Frozen server error body (`ApiErrorBody {code,message,details,request_id}`), from the generated schema. Source: `crates/relvo-panel-core/src/error.rs:67-72`. */
export type ApiErrorBody = components['schemas']['ApiErrorBody'];

/**
 * Server error codes, passed through verbatim from the generated
 * `ApiErrorBody.code` type (frozen `ErrorCode`, `error.rs:15-27`).
 * The two client-local codes below are never sent by the server:
 * `NETWORK_ERROR` (fetch threw before any response) and
 * `UNKNOWN_ERROR` (non-2xx without a parseable error envelope).
 */
export type ServerErrorCode = ApiErrorBody['code'];
export type ClientErrorCode = ServerErrorCode | 'NETWORK_ERROR' | 'UNKNOWN_ERROR';

/**
 * Frozen success envelope (`ApiResponse<T> {data, request_id?}`).
 * The generated operation stubs note the envelope in their
 * descriptions but omit some body schemas, so
 * this local mirror (`crates/relvo-panel-core/src/dto/envelope.rs:22-26`)
 * is what {@link unwrapApiResponse} unwraps at runtime.
 */
export interface ApiEnvelope<T> {
  data: T;
  request_id?: string;
}

/** Successful result after envelope unwrap; `requestId` is carried through for diagnostics/support correlation. */
export interface UnwrappedApiResponse<T> {
  data: T;
  requestId?: string;
  status: number;
}

/**
 * Typed client error. `code` is the frozen server `ErrorCode` union
 * (passed through) or a client-local `NETWORK_ERROR` /
 * `UNKNOWN_ERROR`; `status` is the HTTP status (0 when no response
 * was received); `requestId` preserves the server `request_id`
 * when the envelope carried one. 401s pass through typed like any
 * other code — features decide on redirect, the client never
 * navigates.
 */
export class ApiClientError extends Error {
  readonly code: ClientErrorCode;
  readonly params: Readonly<Record<string, string>>;
  readonly requestId?: string;
  readonly status: number;

  constructor(init: {
    code: ClientErrorCode;
    message: string;
    params?: Record<string, string>;
    requestId?: string;
    status: number;
    cause?: unknown;
  }) {
    super(init.message, init.cause !== undefined ? { cause: init.cause } : undefined);
    this.name = 'ApiClientError';
    this.code = init.code;
    this.params = { ...(init.params ?? {}) };
    this.requestId = init.requestId;
    this.status = init.status;
  }
}

/** Type guard for {@link ApiClientError}. */
export function isApiClientError(value: unknown): value is ApiClientError {
  return value instanceof ApiClientError;
}

/**
 * Read the CSRF token from the non-HttpOnly `relvo_csrf` cookie via
 * `document.cookie` (never `localStorage`). Returns `undefined`
 * outside a browser, when the cookie is absent/empty, or before
 * login has set it — callers then send no CSRF header and the
 * server's login/API-key exemption paths apply.
 */
export function readCsrfToken(cookieString?: string): string | undefined {
  const raw =
    cookieString ?? (typeof document === 'undefined' ? '' : document.cookie);
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() !== CSRF_COOKIE_NAME) continue;
    const value = part.slice(eq + 1).trim();
    if (!value) return undefined;
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }
  return undefined;
}

/**
 * CSRF middleware: for mutating methods (POST/PUT/PATCH/DELETE)
 * attach `x-csrf-token` from the `relvo_csrf` cookie. GET and other
 * safe methods are exempt. An explicitly supplied header (per-call
 * `headers` init) wins and is never overwritten. The header is set
 * in place on the request openapi-fetch built, avoiding body
 * reconstruction; when no cookie exists nothing is set.
 */
export const csrfMiddleware: Middleware = {
  onRequest({ request }) {
    if (!MUTATING_METHODS.has(request.method.toUpperCase())) return request;
    if (request.headers.has(CSRF_HEADER_NAME)) return request;
    const token = readCsrfToken();
    if (!token) return request;
    request.headers.set(CSRF_HEADER_NAME, token);
    return request;
  },
};

/** Structural view of an `openapi-fetch` result, for unwrap helpers. */
interface FetchResultLike {
  data?: unknown;
  error?: unknown;
  response: Response;
}

function isApiErrorBody(value: unknown): value is ApiErrorBody {
  if (typeof value !== 'object' || value === null) return false;
  const body = value as Record<string, unknown>;
  return typeof body.code === 'string' && body.code !== '' && typeof body.message === 'string';
}

function isEnvelope(value: unknown): value is ApiEnvelope<unknown> {
  return typeof value === 'object' && value !== null && 'data' in value;
}

/** Map a non-2xx `openapi-fetch` error to a typed {@link ApiClientError}, preserving `code`/`details`/`request_id` from the frozen envelope when present. */
export function toApiClientError(error: unknown, response: Response): ApiClientError {
  if (error instanceof ApiClientError) return error;
  if (isApiErrorBody(error)) {
    return new ApiClientError({
      code: error.code as ServerErrorCode,
      message: error.message,
      params:
        typeof error.details === 'object' && error.details !== null
          ? (error.details as Record<string, string>)
          : {},
      requestId: typeof error.request_id === 'string' ? error.request_id : undefined,
      status: response.status,
    });
  }
  return new ApiClientError({
    code: 'UNKNOWN_ERROR',
    message: 'Unexpected response',
    status: response.status,
  });
}

/**
 * Await an `openapi-fetch` call, unwrap the `ApiResponse<T>`
 * envelope to its `data`, and carry `request_id` + HTTP `status`.
 * Bare success bodies such as `/api/v1/health` pass through as `data`
 * without a `requestId`. The thrown {@link ApiClientError} carries
 * the server envelope for non-2xx responses, `UNKNOWN_ERROR` for
 * failures without an envelope, and
 * `NETWORK_ERROR` (status 0, `cause` preserved) when fetch itself
 * throws. Specify `T` explicitly for the unwrapped payload type,
 * e.g. `unwrapApiResponse<MeResponse>(apiClient.GET('/api/v1/auth/me'))`.
 */
export async function unwrapApiResponse<T = unknown>(
  promise: Promise<FetchResultLike>,
): Promise<UnwrappedApiResponse<T>> {
  let result: FetchResultLike;
  try {
    result = await promise;
  } catch (cause) {
    throw new ApiClientError({
      code: 'NETWORK_ERROR',
      message: 'Network request failed',
      status: 0,
      cause,
    });
  }
  if (result.error !== undefined || !result.response.ok) {
    throw toApiClientError(result.error, result.response);
  }
  const body = result.data;
  if (isEnvelope(body)) {
    return {
      data: body.data as T,
      requestId: typeof body.request_id === 'string' ? body.request_id : undefined,
      status: result.response.status,
    };
  }
  return { data: body as T, requestId: undefined, status: result.response.status };
}

/** Convenience over {@link unwrapApiResponse} when only the payload is needed (envelope `request_id` is dropped on success; it is preserved on the thrown {@link ApiClientError}). */
export async function unwrapApiData<T = unknown>(
  promise: Promise<FetchResultLike>,
): Promise<T> {
  return (await unwrapApiResponse<T>(promise)).data;
}

export interface CreateApiClientOptions {
  /** Overrides the boot-derived `secretBasePath` base (tests / odd mounts). */
  baseUrl?: string;
}

/**
 * Create a typed panel API client: `baseUrl` from boot config
 * (`secretBasePath`; generated paths already include `apiBasePath`),
 * `credentials: 'include'` always (session + CSRF cookies ride on
 * API calls), and the CSRF middleware above. Usage is the plain
 * openapi-fetch surface, e.g.
 * `apiClient.GET('/api/v1/auth/me')`, completed with
 * {@link unwrapApiResponse} / {@link unwrapApiData}.
 */
export function createApiClient(options: CreateApiClientOptions = {}) {
  const baseUrl = options.baseUrl ?? getBootConfig().secretBasePath;
  const client = createClient<paths>({
    baseUrl,
    credentials: 'include',
  });
  client.use(csrfMiddleware);
  return client;
}

export type ApiClient = ReturnType<typeof createApiClient>;

export const apiClient = createApiClient();

/* ------------------------------------------------------------------ */
/* Plane-B server-sent events: GET {secret}/api/v1/stream/events      */
/* ------------------------------------------------------------------ */

/**
 * SSE event vocabulary: EVERY type the server can stream. The SSE
 * forwarder subscribes to the panel event bus and forwards each
 * event unfiltered (`crates/relvo-panel/src/router.rs:74,90-95`),
 * and browsers never dispatch a named event without a matching
 * listener — so defaults must cover all bus-published types, not
 * just hub agent events (frozen in `hub/web.rs:17-31`, published
 * from `hub/handlers.rs`/`hub/session.rs`): `route.status`,
 * `node.metrics`, `diag.progress`, `reachability.result`,
 * `ringlog.snapshot`, `upgrade.status`. Plus `route.changed`
 * (`services/route.rs:97,123`); `quota.grant_changed` /
 * `quota.policy_changed` (`services/quota/grant.rs`,
 * `services/quota/policy.rs`, via `services/quota.rs:276`);
 * `quota_alert` / `quota_exceeded` (`services/billing/quota.rs`);
 * `node_quota_alert` / `node_quota_no_new` / `node_quota_fused` /
 * `node_quota_restored` (`services/lifecycle/sweep.rs`) and
 * `route_reactivated` (`services/lifecycle/reactivate.rs`).
 * `resync.required` is emitted by the forwarder itself on lag
 * (`router.rs:104`). Wire format `id:`/`event:`/`data:` carries
 * the `PanelEvent.payload` only, not the `WebEvent` wrapper.
 */
export const PANEL_EVENT_TYPES = [
  'route.status',
  'route.rate',
  'route.stage_changed',
  'route.changed',
  'node.metrics',
  'diag.progress',
  'reachability.result',
  'ringlog.snapshot',
  'upgrade.status',
  'quota.grant_changed',
  'quota.policy_changed',
  'quota_alert',
  'quota_exceeded',
  'node_quota_alert',
  'node_quota_no_new',
  'node_quota_fused',
  'node_quota_restored',
  'route_reactivated',
  'resync.required',
] as const;

export type PanelEventType = (typeof PANEL_EVENT_TYPES)[number];

export interface PanelStreamEvent<TPayload = unknown> {
  /** SSE event name (see {@link PANEL_EVENT_TYPES}). */
  type: PanelEventType | (string & {});
  /** JSON-parsed `data:` payload, or the raw string when not JSON. */
  data: TPayload;
  /** Per-connection sequence (`id:`), as sent by the server. */
  lastEventId: string;
}

export interface PanelStreamHandle {
  /** Underlying `EventSource` (exposed for feature-level tuning). */
  readonly source: EventSource;
  /** Stop listening and close the connection. Idempotent. */
  close(): void;
}

export interface ConnectPanelEventsOptions {
  onEvent: (event: PanelStreamEvent) => void;
  /** Transport errors (incl. the 401 the browser hides behind a generic Event). Features decide whether to refetch `/auth/me` / redirect; the client never navigates and never reconnects on its own policy. */
  onError?: (event: Event) => void;
  onOpen?: () => void;
  /** Event names to subscribe; defaults to {@link PANEL_EVENT_TYPES}. Browser `EventSource` has no wildcard listener, so unknown future event types must be listed here to be received. */
  eventTypes?: readonly string[];
}

/** Absolute SSE URL for the boot-derived mount: `{secretBasePath}{apiBasePath}/stream/events`. */
export function panelEventsUrl(): string {
  const { secretBasePath, apiBasePath } = getBootConfig();
  const apiPrefix = apiBasePath === '/' ? '' : apiBasePath;
  return `${secretBasePath}${apiPrefix}/stream/events`;
}

/**
 * Open a credentialed `EventSource` to the Plane-B stream and
 * dispatch parsed events to `onEvent`. GET-only, so no CSRF header
 * is involved; `withCredentials: true` sends the session cookie
 * (the server fails closed with 401 when unauthenticated).
 * No reconnect policy is invented here: the browser's built-in
 * EventSource retry plus feature-level `onError` handling are the
 * whole story, and {@link PanelStreamHandle.close} ends it.
 */
export function connectPanelEvents(
  options: ConnectPanelEventsOptions,
): PanelStreamHandle {
  const source = new EventSource(panelEventsUrl(), { withCredentials: true });
  let closed = false;

  const listener = (raw: MessageEvent) => {
    if (closed) return;
    let data: unknown = raw.data;
    if (typeof raw.data === 'string') {
      try {
        data = JSON.parse(raw.data) as unknown;
      } catch {
        data = raw.data;
      }
    }
    options.onEvent({
      type: raw.type,
      data,
      lastEventId: raw.lastEventId,
    });
  };
  for (const type of options.eventTypes ?? PANEL_EVENT_TYPES) {
    source.addEventListener(type, listener);
  }
  if (options.onOpen) source.onopen = () => options.onOpen?.();
  if (options.onError) source.onerror = (event) => options.onError?.(event);

  return {
    source,
    close() {
      if (closed) return;
      closed = true;
      source.onopen = null;
      source.onerror = null;
      source.close();
    },
  };
}
