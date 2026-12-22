//! Security-admin HTTP handlers: invites, security
//! settings, login-lockout unlock, and the audit-log read surface.
//! Merged into [`super::router`]; every route requires
//! security-admin authority (`security::admin`) and mutating
//! routes pass the frozen CSRF/Origin guard. Invite plaintext is
//! returned exactly once (create response); no route ever returns
//! a code hash, session/CSRF token, or alert secret.

use std::net::{IpAddr, SocketAddr};

use axum::Extension;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, Method};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{client_ip, validate_csrf};
use crate::dto::ApiResponse;
use crate::error::ApiError;
use crate::routes::auth::AuthSubjectExtractor;
use crate::security::admin::require_security_admin;
use crate::security::audit::{AuditService, SecurityEventRecord};
use crate::security::invites::InviteService;
use crate::security::lockout::LoginLockoutService;
use crate::security::settings::{SecuritySettings, SecuritySettingsPatch, SecuritySettingsService};
use crate::state::AppState;
use crate::traits::AuthSubject;

/// Admin sub-router merged by `routes::sessions::router`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/invites", axum::routing::post(create_invite))
        .route("/auth/invites", axum::routing::get(list_invites))
        .route("/auth/invites/{id}", axum::routing::delete(revoke_invite))
        .route("/auth/security-settings", axum::routing::get(get_settings))
        .route(
            "/auth/security-settings",
            axum::routing::put(update_settings),
        )
        .route(
            "/auth/login-lockouts/unlock",
            axum::routing::post(unlock_lockout),
        )
        .route(
            "/auth/alerts/test",
            axum::routing::post(super::alerts::send),
        )
        .route("/auth/security-events", axum::routing::get(list_events))
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct PageQueryParams {
    pub limit: Option<u64>,
    pub offset: Option<u64>,
    pub action: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct InviteQuery {
    limit: Option<u64>,
    offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockRequest {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub ip: Option<IpAddr>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecurityEventResponse {
    pub id: Uuid,
    pub actor_user_id: Option<Uuid>,
    pub action: String,
    pub target_user_id: Option<Uuid>,
    pub target_label: Option<String>,
    pub client_ip: Option<String>,
    pub outcome: String,
    pub detail: Option<serde_json::Value>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<&SecurityEventRecord> for SecurityEventResponse {
    fn from(e: &SecurityEventRecord) -> Self {
        Self {
            id: e.id,
            actor_user_id: e.actor_user_id,
            action: e.action.clone(),
            target_user_id: e.target_user_id,
            target_label: e.target_label.clone(),
            client_ip: e.client_ip.clone(),
            outcome: e.outcome.clone(),
            detail: e.detail.clone(),
            created_at: e.created_at,
        }
    }
}

async fn require_admin(state: &AppState, subject: &AuthSubject) -> Result<(), ApiError> {
    require_security_admin(&state.authorizer, subject, None).await
}

fn invites(state: &AppState) -> std::sync::Arc<InviteService> {
    InviteService::with_authorizer(state.db.clone(), Some(state.authorizer.clone()))
}

async fn create_invite(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    validate_csrf(&state, &Method::POST, &headers).await?;
    require_admin(&state, &subject).await?;
    let created = invites(&state)
        .create(&subject, Some(client_ip(connect.as_ref())))
        .await?;
    Ok(Json(ApiResponse::new(serde_json::json!({
        "id": created.id,
        "code": created.code.as_str(),
        "expires_at": created.expires_at,
    }))))
}

async fn list_invites(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Query(query): Query<InviteQuery>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    require_admin(&state, &subject).await?;
    let rows = invites(&state)
        .list(
            &subject,
            query.limit.unwrap_or(0),
            query.offset.unwrap_or(0),
        )
        .await?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "created_by": r.created_by,
                "used_by": r.used_by,
                "expires_at": r.expires_at,
                "created_at": r.created_at,
                "used_at": r.used_at,
            })
        })
        .collect();
    Ok(Json(ApiResponse::new(
        serde_json::json!({ "items": items }),
    )))
}

async fn revoke_invite(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    validate_csrf(&state, &Method::DELETE, &headers).await?;
    require_admin(&state, &subject).await?;
    invites(&state)
        .revoke(&subject, id, Some(client_ip(connect.as_ref())))
        .await?;
    Ok(Json(ApiResponse::new(serde_json::json!({}))))
}

async fn get_settings(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
) -> Result<Json<ApiResponse<SecuritySettings>>, ApiError> {
    require_admin(&state, &subject).await?;
    let settings = SecuritySettingsService::new(state.db.clone()).get().await?;
    Ok(Json(ApiResponse::new(settings)))
}

async fn update_settings(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<SecuritySettingsPatch>,
) -> Result<Json<ApiResponse<SecuritySettings>>, ApiError> {
    validate_csrf(&state, &Method::PUT, &headers).await?;
    require_admin(&state, &subject).await?;
    let updated = SecuritySettingsService::new(state.db.clone())
        .update(&subject, Some(client_ip(connect.as_ref())), &body)
        .await?;
    Ok(Json(ApiResponse::new(updated)))
}

async fn unlock_lockout(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<UnlockRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    validate_csrf(&state, &Method::POST, &headers).await?;
    require_admin(&state, &subject).await?;
    let ip: IpAddr = client_ip(connect.as_ref());
    // Wire the state limiter so an unlock also clears the
    // per-email/per-IP limiter tier (`LoginLockoutService::unlock`);
    // without it the login path's limiter reservation would keep
    // refusing the subject after a successful unlock.
    let service = LoginLockoutService::with_limiter(state.db.clone(), state.login_limiter.clone());
    match (&body.email, body.ip) {
        (Some(email), None) => {
            let email_norm = crate::services::auth::limiter::normalize_email(email);
            service
                .unlock_account(&subject, &email_norm, Some(ip))
                .await?;
        }
        (None, Some(target_ip)) => {
            service.unlock_ip(&subject, target_ip, Some(ip)).await?;
        }
        _ => {
            return Err(ApiError::bad_request(
                "Exactly one of email or ip is required",
            ));
        }
    }
    Ok(Json(ApiResponse::new(serde_json::json!({}))))
}

async fn list_events(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Query(query): Query<PageQueryParams>,
) -> Result<Json<ApiResponse<Vec<SecurityEventResponse>>>, ApiError> {
    require_admin(&state, &subject).await?;
    let rows = AuditService::new(state.db.clone())
        .query(
            query.action.as_deref(),
            query.limit.unwrap_or(0),
            query.offset.unwrap_or(0),
        )
        .await?;
    Ok(Json(ApiResponse::new(
        rows.iter().map(SecurityEventResponse::from).collect(),
    )))
}
