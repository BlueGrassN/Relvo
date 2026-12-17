//! `POST /auth/register` handler.
//!
//! Mount [`router`] under `{secret_base_path}/api/v1`
//! beside `routes::sessions::router()`. No session cookie is set
//! on success; clients log in through the normal flow.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use axum::Extension;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, post};
use axum::{Json, Router};
use chrono::Utc;

use super::registration::PendingRegistration;
use super::{LoginLockoutService, RegisteredUser, RegistrationService};
use crate::dto::{ApiResponse, SecretString};
use crate::error::ApiError;
use crate::state::AppState;

pub const PATH: &str = "/auth/register";

/// Default POST for the panel's common API tree.
pub fn register_post() -> MethodRouter<AppState> {
    post(register_handler)
}

/// Registration router. Mount under `/api/v1` in the binary.
pub fn router() -> Router<AppState> {
    Router::new().route(PATH, register_post())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    email: String,
    password: SecretString,
    #[serde(default)]
    invite_code: Option<SecretString>,
}

impl fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("email", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("invite_code", &"[REDACTED]")
            .finish()
    }
}

async fn register_handler(
    State(state): State<AppState>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<RegisterRequest>,
) -> Result<Response, ApiError> {
    let pending = body.begin(&state, connect, &headers).await?;
    Ok(created(&pending.commit().await?))
}

impl RegisterRequest {
    /// Apply all HTTP registration checks before accepting account writes.
    pub async fn begin(
        self,
        state: &AppState,
        connect: Option<Extension<ConnectInfo<SocketAddr>>>,
        headers: &HeaderMap,
    ) -> Result<PendingRegistration, ApiError> {
        crate::routes::auth::csrf::check_origin_if_present(headers)?;
        let ip = connect.map_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), |c| c.0.ip());
        let password = self.password.into_zeroizing();
        let invite = self.invite_code.map(SecretString::into_zeroizing);
        let lockout = LoginLockoutService::new(state.db.clone());
        RegistrationService::with_lockout(state.db.clone(), Some(lockout))
            .begin(&self.email, &password, invite.as_ref(), ip, Utc::now())
            .await
    }
}

/// Registration never issues a session cookie.
#[must_use]
pub fn created(out: &RegisteredUser) -> Response {
    (
        StatusCode::CREATED,
        Json(ApiResponse::new(serde_json::json!({
            "user_id": out.user_id,
            "workspace_id": out.workspace_id,
            "email": out.email_norm,
        }))),
    )
        .into_response()
}
