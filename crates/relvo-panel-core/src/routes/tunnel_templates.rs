//! Authenticated personal catalog. Cookie/CSRF middleware is installed by
//! the same router assembly as route management.
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use super::routes::Subject;
use crate::dto::envelope::ApiResponse;
use crate::dto::tunnel_template::TunnelTemplateUpdate;
use crate::error::ApiError;
use crate::services::quota::validation;
use crate::services::tunnel_templates as service;
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    expected_user_id: Option<Uuid>,
}

async fn read(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(workspace): Path<Uuid>,
    Query(scope): Query<Scope>,
) -> Result<impl IntoResponse, ApiError> {
    let catalog = service::read(&state, &subject, workspace, scope.expected_user_id).await?;
    Ok((
        [(CACHE_CONTROL, "private, no-store")],
        Json(ApiResponse::new(catalog)),
    ))
}

async fn replace(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(workspace): Path<Uuid>,
    body: Result<Json<TunnelTemplateUpdate>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    // Axum's detailed error may include an unrecognized, sensitive key.
    let Json(update) = body.map_err(|_| validation("paths", "invalid tunnel template request"))?;
    let catalog = service::replace(&state, &subject, workspace, update).await?;
    Ok((
        [(CACHE_CONTROL, "private, no-store")],
        Json(ApiResponse::new(catalog)),
    ))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/workspaces/{workspace_id}/tunnel-templates",
            get(read).put(replace),
        )
        .layer(DefaultBodyLimit::max(service::MAX_BYTES))
}
