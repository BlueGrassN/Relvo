//! Session administration and security endpoints include
//! `GET /auth/sessions`, `DELETE /auth/sessions/{id}`,
//! `POST /auth/sessions/revoke-all`, plus the admin sub-surfaces in
//! [`admin`] (invites, security settings, lockout unlock, audit
//! list). Mount under `{secret_base_path}/api/v1` in the binary,
//! beside `routes::auth::router()` and
//! `security::register_route::router()` (registration).
//!
//! Any authenticated user may manage their own sessions; another
//! user's sessions, invites, settings, unlocks, and the audit log
//! require security-admin authority (`system.admin` scope /
//! super-admin role — see `security::admin`). Mutating requests go
//! through the frozen CSRF/Origin guard (`routes::auth::csrf`).

pub mod admin;
pub mod alerts;

use std::net::{IpAddr, SocketAddr};

use axum::Extension;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, Method};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::dto::ApiResponse;
use crate::error::ApiError;
use crate::routes::auth::AuthSubjectExtractor;
use crate::routes::auth::csrf::{SESSION_COOKIE_NAME, cookie_value, validate_mutating_request};
use crate::security::session_admin::{SessionAdminService, SessionSummary};
use crate::state::AppState;

/// Sessions + security-admin router. Mount under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/sessions", axum::routing::get(list_sessions))
        .route("/auth/sessions/{id}", axum::routing::delete(revoke_session))
        .route("/auth/sessions/revoke-all", axum::routing::post(revoke_all))
        .merge(admin::router())
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct SessionListQuery {
    pub user_id: Option<Uuid>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionResponse {
    pub id: Uuid,
    pub user_id: Uuid,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<Uuid>,
    pub auth_method: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

impl From<&SessionSummary> for SessionResponse {
    fn from(s: &SessionSummary) -> Self {
        Self {
            id: s.id,
            user_id: s.user_id,
            role: s.role.clone(),
            tenant_id: s.tenant_id,
            auth_method: s.auth_method.clone(),
            created_at: s.created_at,
            expires_at: s.expires_at,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAllRequest {
    pub user_id: Uuid,
}

pub(crate) fn client_ip(connect: Option<&Extension<ConnectInfo<SocketAddr>>>) -> IpAddr {
    connect.map_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), |c| c.0.ip())
}

pub(crate) async fn validate_csrf(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let token = cookie_value(headers, SESSION_COOKIE_NAME);
    let store = state.session_store.as_deref();
    validate_mutating_request(method, headers, store, token.as_deref()).await
}

pub(crate) fn session_admin(
    state: &AppState,
) -> Result<std::sync::Arc<SessionAdminService>, ApiError> {
    let store = state
        .session_store
        .clone()
        .ok_or_else(|| ApiError::internal("session store not configured"))?;
    Ok(SessionAdminService::new(
        state.db.clone(),
        store,
        state.authorizer.clone(),
    ))
}

async fn list_sessions(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Query(query): Query<SessionListQuery>,
) -> Result<Json<ApiResponse<Vec<SessionResponse>>>, ApiError> {
    let service = session_admin(&state)?;
    let rows = service
        .list_sessions(
            &subject,
            query.user_id,
            query.limit.unwrap_or(0),
            query.offset.unwrap_or(0),
        )
        .await?;
    Ok(Json(ApiResponse::new(
        rows.iter().map(SessionResponse::from).collect(),
    )))
}

async fn revoke_session(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    validate_csrf(&state, &Method::DELETE, &headers).await?;
    let service = session_admin(&state)?;
    service
        .revoke_session(&subject, id, Some(client_ip(connect.as_ref())))
        .await?;
    Ok(Json(ApiResponse::new(serde_json::json!({}))))
}

async fn revoke_all(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<RevokeAllRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    validate_csrf(&state, &Method::POST, &headers).await?;
    let ip = client_ip(connect.as_ref());
    let service = session_admin(&state)?;
    let count = service
        .revoke_all_for_user(&subject, body.user_id, Some(ip))
        .await?;
    Ok(Json(ApiResponse::new(
        serde_json::json!({ "revoked_count": count }),
    )))
}
