//! CSRF / `Origin` guard for mutating requests.
//!
//! ## Cookie and header contract
//!
//! - Session cookie: [`SESSION_COOKIE_NAME`] (`relvo_session`),
//!   `HttpOnly`, `SameSite=Lax`, `Path=/`.
//! - CSRF cookie: [`CSRF_COOKIE_NAME`] (`relvo_csrf`), **not**
//!   `HttpOnly` (JS must read and echo it), `SameSite=Lax`, `Path=/`.
//! - CSRF header: [`CSRF_HEADER_NAME`] (`x-csrf-token`); the frontend
//!   echoes the `relvo_csrf` cookie value in this header.
//! - Mutating methods: `POST|PUT|PATCH|DELETE` (safe methods exempt).
//!
//! Rule for a mutating request carrying a session cookie: the
//! `Origin` header (fallback `Referer`) host must equal the `Host`
//! header **and** `x-csrf-token` must equal the session's CSRF token
//! (compared constant-time over SHA-256 hashes). The login endpoint
//! is exempt from the token check (no session exists yet) but a
//! present `Origin`/`Referer` with a foreign host is still rejected.
//! The global [`csrf_origin_guard`] and the authentication handlers
//! use the same validation helpers, so the checks also apply when
//! the handlers run without the global layer.

use axum::http::{HeaderMap, Method, Request};
use axum::middleware::Next;
use axum::response::Response;

use crate::error::ApiError;
use crate::services::auth::session::SessionStore;
use crate::services::auth::sha256::{constant_time_eq, sha256_hex};

/// Session cookie name (frozen).
pub const SESSION_COOKIE_NAME: &str = "relvo_session";
/// CSRF cookie name (frozen, readable by JS).
pub const CSRF_COOKIE_NAME: &str = "relvo_csrf";
/// CSRF echo header name (frozen).
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";
/// Cookie `Path` attribute for both auth cookies (frozen).
pub const AUTH_COOKIE_PATH: &str = "/";

/// True for methods that mutate state.
#[must_use]
pub fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn forbidden(message: &str) -> ApiError {
    ApiError::forbidden(message.to_owned())
}

/// Extract a cookie value from the `Cookie` header by name.
#[must_use]
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let pair = pair.trim();
        if let Some((k, v)) = pair.split_once('=')
            && k.trim() == name
        {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_owned());
            }
        }
    }
    None
}

/// Host portion of an `Origin`/`Referer` value (`scheme://host[:port]/…`).
fn origin_host(headers: &HeaderMap) -> Option<String> {
    for name in [axum::http::header::ORIGIN, axum::http::header::REFERER] {
        if let Some(value) = headers.get(name).and_then(|v| v.to_str().ok())
            && let Some(rest) = value.split("://").nth(1)
        {
            let authority = rest
                .split(['/', '?', '#'])
                .next()
                .unwrap_or_default()
                .trim();
            if !authority.is_empty() {
                return Some(authority.to_lowercase());
            }
        }
    }
    None
}

fn request_host(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| h.trim().to_lowercase())
        .filter(|h| !h.is_empty())
}

/// Reject when an `Origin`/`Referer` is present but its host differs
/// from `Host`. Absent origin headers pass (non-browser clients).
pub fn check_origin_if_present(headers: &HeaderMap) -> Result<(), ApiError> {
    match (origin_host(headers), request_host(headers)) {
        (Some(origin), Some(host)) if origin != host => {
            Err(forbidden("Origin does not match Host"))
        }
        _ => Ok(()),
    }
}

/// Require an `Origin`/`Referer` whose host equals `Host`.
pub fn check_origin_required(headers: &HeaderMap) -> Result<(), ApiError> {
    match (origin_host(headers), request_host(headers)) {
        (Some(origin), Some(host)) if origin == host => Ok(()),
        (Some(_), Some(_)) => Err(forbidden("Origin does not match Host")),
        _ => Err(forbidden("Origin or Referer header required")),
    }
}

/// Constant-time CSRF token check against the session's stored hash.
pub async fn check_csrf_token(
    headers: &HeaderMap,
    store: &SessionStore,
    session_token: &str,
) -> Result<(), ApiError> {
    let presented = headers.get(CSRF_HEADER_NAME).and_then(|v| v.to_str().ok());
    let Some(presented) = presented.filter(|v| !v.is_empty()) else {
        return Err(forbidden("CSRF token required"));
    };
    let Some(stored_hash) = store.csrf_hash_for(session_token).await? else {
        return Err(forbidden("Session required for CSRF validation"));
    };
    let presented_hash = sha256_hex(presented.as_bytes());
    if constant_time_eq(presented_hash.as_bytes(), stored_hash.as_bytes()) {
        Ok(())
    } else {
        Err(forbidden("CSRF token mismatch"))
    }
}

/// Full guard for one request. Safe methods always pass. Mutating
/// requests with a session cookie require matching Origin/Referer +
/// CSRF token; a session cookie with no wired store fails closed
/// (never falls through to the origin-only rule). Mutating requests
/// without a session cookie (login, API-key calls) only get the
/// present-origin check.
pub async fn validate_mutating_request(
    method: &Method,
    headers: &HeaderMap,
    store: Option<&SessionStore>,
    session_token: Option<&str>,
) -> Result<(), ApiError> {
    if !is_mutating(method) {
        return Ok(());
    }
    match (store, session_token) {
        (Some(store), Some(token)) => {
            check_origin_required(headers)?;
            check_csrf_token(headers, store, token).await
        }
        (None, Some(_)) => Err(forbidden("Session store unavailable")),
        _ => check_origin_if_present(headers),
    }
}

/// Axum middleware form for global application by the binary
/// (`axum::middleware::from_fn_with_state(state, csrf_origin_guard)`).
/// The `/auth/login` path receives the origin-only rule; every other
/// mutating path with a session cookie gets Origin + CSRF enforcement.
pub async fn csrf_origin_guard(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    let headers = request.headers().clone();
    let is_login = path.ends_with("/auth/login");
    let guard = async {
        if is_login {
            if is_mutating(&method) {
                check_origin_if_present(&headers)?;
            }
            return Ok::<(), ApiError>(());
        }
        let token = cookie_value(&headers, SESSION_COOKIE_NAME);
        let store = state.session_store.as_deref();
        validate_mutating_request(&method, &headers, store, token.as_deref()).await
    };
    match guard.await {
        Ok(()) => next.run(request).await,
        Err(err) => err.into_response_for_middleware(),
    }
}

trait IntoResponseForMiddleware {
    fn into_response_for_middleware(self) -> Response;
}

impl IntoResponseForMiddleware for ApiError {
    fn into_response_for_middleware(self) -> Response {
        use axum::response::IntoResponse;
        self.into_response()
    }
}
