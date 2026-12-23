//! Authentication endpoints: `POST /auth/login`,
//! `POST /auth/logout`, `GET /auth/me`, plus
//! `GET /capabilities` (mounted by the binary under `/api/v1`).
//!
//! The frontend and global middleware share the cookie and CSRF
//! constants defined in [`csrf`].

pub mod csrf;

pub use csrf::{
    AUTH_COOKIE_PATH, CSRF_COOKIE_NAME, CSRF_HEADER_NAME, SESSION_COOKIE_NAME, csrf_origin_guard,
};

use std::net::{IpAddr, SocketAddr};

use axum::Extension;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

use crate::dto::{
    ApiResponse, CapabilitiesResponse, ChangePasswordRequest, ChangePasswordResponse, LoginRequest,
    LogoutRequest, MeResponse,
};

use crate::error::{ApiError, ErrorCode};
use crate::security::audit::{
    ACTION_LOGIN_FAILED, ACTION_LOGIN_SUCCEEDED, AuditService, OUTCOME_FAILURE, OUTCOME_SUCCESS,
};
use crate::security::lockout::normalize_email;
use crate::services::auth::AuthService;
use crate::services::capabilities::CapabilitiesService;
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

/// Auth + capabilities router. Mount under `/api/v1` in the binary.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/login", axum::routing::post(login))
        .route(
            "/auth/change-password",
            axum::routing::post(change_password),
        )
        .route("/auth/logout", axum::routing::post(logout))
        .route("/auth/me", axum::routing::get(me))
        .route("/capabilities", axum::routing::get(capabilities))
}

/// Authenticated subject extractor: resolves the session cookie
/// through the wired `SessionStore`. A missing, expired or no longer
/// authorized cookie is `401`; a database error stays an internal error.
pub struct AuthSubjectExtractor(pub AuthSubject);

impl FromRequestParts<AppState> for AuthSubjectExtractor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let OptionalAuthSubject(subject) =
            OptionalAuthSubject::from_request_parts(parts, state).await?;
        let subject = subject.ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
        Ok(Self(subject))
    }
}

/// Optional subject extractor for public-but-personalized endpoints
/// (capabilities): no valid cookie is anonymous; a lookup error is not
/// treated as a valid or privileged session.
pub struct OptionalAuthSubject(pub Option<AuthSubject>);

impl FromRequestParts<AppState> for OptionalAuthSubject {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Some(store) = state.session_store.as_ref() else {
            return Ok(Self(None));
        };
        let Some(token) = csrf::cookie_value(&parts.headers, SESSION_COOKIE_NAME) else {
            return Ok(Self(None));
        };
        Ok(Self(store.get_subject(&token).await?))
    }
}

/// Use the transport peer (or the verified client IP supplied by the outer
/// trusted-proxy middleware) for password checks. In-process routers
/// without transport metadata share the same loopback budget.
#[must_use]
pub fn client_ip(connect: Option<&Extension<ConnectInfo<SocketAddr>>>) -> IpAddr {
    connect.map_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), |c| c.0.ip())
}

fn wants_secure(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').next().unwrap_or_default().trim() == "https")
}

fn build_cookie(
    name: &'static str,
    value: &str,
    http_only: bool,
    max_age_secs: i64,
    secure: bool,
) -> String {
    // Serialized manually: the `cookie` builder's `max_age` takes a
    // `time::Duration` from a crate panel-core has no dep edge to.
    let mut s =
        format!("{name}={value}; Path={AUTH_COOKIE_PATH}; SameSite=Lax; Max-Age={max_age_secs}");
    if http_only {
        s.push_str("; HttpOnly");
    }
    if secure {
        s.push_str("; Secure");
    }
    s
}

fn clear_cookie(name: &'static str, http_only: bool, secure: bool) -> String {
    build_cookie(name, "", http_only, 0, secure)
}

fn cookie_headers(cookies: &[String]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for cookie in cookies {
        if let Ok(value) = axum::http::HeaderValue::from_str(cookie) {
            headers.append(axum::http::header::SET_COOKIE, value);
        }
    }
    headers
}

async fn login(
    State(state): State<AppState>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    csrf::check_origin_if_present(&headers)?;
    let auth = AuthService::from_state(&state)?;
    let ip = client_ip(connect.as_ref());
    let email_norm = normalize_email(&body.email);
    let presented = csrf::cookie_value(&headers, SESSION_COOKIE_NAME);
    let outcome = match auth
        .login(
            &body.email,
            body.password.as_ref().as_bytes(),
            ip,
            presented.as_deref(),
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            if err.code == ErrorCode::Unauthorized {
                let audit = AuditService::new(state.db.clone());
                if let Err(audit_err) = audit
                    .record(
                        None,
                        ACTION_LOGIN_FAILED,
                        None,
                        Some(email_norm.clone()),
                        Some(ip.to_string()),
                        OUTCOME_FAILURE,
                        None,
                    )
                    .await
                {
                    tracing::warn!(error = %audit_err, "login failure audit failed");
                }
            }
            return Err(err);
        }
    };
    Ok(login_response(&auth, &headers, ip, email_norm, outcome).await)
}

/// Issue the standard cookie pair and success audit for an admitted login.
pub async fn login_response(
    auth: &AuthService,
    headers: &HeaderMap,
    ip: IpAddr,
    email_norm: String,
    outcome: crate::services::auth::LoginOutcome,
) -> Response {
    let audit = AuditService::new(auth.sessions().db().clone());
    if let Err(audit_err) = audit
        .record_for(
            &outcome.subject,
            ACTION_LOGIN_SUCCEEDED,
            None,
            Some(email_norm),
            Some(ip.to_string()),
            OUTCOME_SUCCESS,
            None,
        )
        .await
    {
        tracing::warn!(error = %audit_err, "login success audit failed");
    }
    let ttl_secs = auth.sessions().ttl().num_seconds();
    let secure = wants_secure(headers);
    let headers_out = cookie_headers(&[
        build_cookie(
            SESSION_COOKIE_NAME,
            &outcome.session.session_token,
            true,
            ttl_secs,
            secure,
        ),
        build_cookie(
            CSRF_COOKIE_NAME,
            &outcome.session.csrf_token,
            false,
            ttl_secs,
            secure,
        ),
    ]);
    (
        StatusCode::OK,
        headers_out,
        Json(ApiResponse::new(MeResponse::from(&outcome.subject))),
    )
        .into_response()
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    _body: Option<Json<LogoutRequest>>,
) -> Result<Response, ApiError> {
    let token = csrf::cookie_value(&headers, SESSION_COOKIE_NAME);
    let store = state.session_store.as_deref();
    csrf::validate_mutating_request(&axum::http::Method::POST, &headers, store, token.as_deref())
        .await?;
    if let (Some(auth), Some(token_ref)) = (state.session_store.as_ref(), token.as_deref()) {
        auth.revoke(token_ref).await?;
    }
    Ok(signed_out(&headers, serde_json::json!({})))
}

fn signed_out(headers: &HeaderMap, data: impl serde::Serialize) -> Response {
    let secure = wants_secure(headers);
    let mut headers_out = cookie_headers(&[
        clear_cookie(SESSION_COOKIE_NAME, true, secure),
        clear_cookie(CSRF_COOKIE_NAME, false, secure),
    ]);
    headers_out.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    (StatusCode::OK, headers_out, Json(ApiResponse::new(data))).into_response()
}

async fn change_password(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Result<Json<ChangePasswordRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let token = csrf::cookie_value(&headers, SESSION_COOKIE_NAME)
        .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
    csrf::validate_mutating_request(
        &axum::http::Method::POST,
        &headers,
        state.session_store.as_deref(),
        Some(&token),
    )
    .await?;
    // JSON diagnostics may quote input. Keep the response independent of the body.
    let Json(request) =
        body.map_err(|_| ApiError::bad_request("Invalid password change request"))?;
    AuthService::from_state(&state)?
        .change_password(&subject, &token, request, client_ip(connect.as_ref()))
        .await?;
    Ok(signed_out(
        &headers,
        ChangePasswordResponse { changed: true },
    ))
}

async fn me(AuthSubjectExtractor(subject): AuthSubjectExtractor) -> Json<ApiResponse<MeResponse>> {
    Json(ApiResponse::new(MeResponse::from(&subject)))
}

async fn capabilities(
    State(state): State<AppState>,
    OptionalAuthSubject(subject): OptionalAuthSubject,
) -> Result<Json<ApiResponse<CapabilitiesResponse>>, ApiError> {
    let mut extra = Vec::new();
    if let Some(viewer) = subject.as_ref()
        && viewer.tenant_id.is_some()
    {
        match state
            .authorizer
            .authorize(
                viewer,
                AuthAction::Create,
                AuthResource::Route,
                viewer.tenant_id,
            )
            .await
        {
            Ok(()) => extra.push("routes.create".to_owned()),
            Err(err) if err.code == ErrorCode::Forbidden => {}
            Err(err) => return Err(err),
        }
    }
    if subject.is_some()
        && let Some(limit) = state.assigned_streams.path_limit
    {
        extra.push(format!("routes.max_hops.{limit}"));
    }
    if let Some(viewer) = subject.as_ref() {
        extra.extend(state.authorizer.session_capabilities(viewer).await);
    }
    let service = CapabilitiesService::with_extensions(extra);
    Ok(Json(ApiResponse::new(
        service.response_for(subject.as_ref()),
    )))
}
