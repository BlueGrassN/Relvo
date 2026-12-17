//! Quota HTTP handlers: `/api/v1/quota-policies` and
//! `/api/v1/quota-grants` CRUD + grant actions, frozen envelope,
//! `state.authorizer` checked fail-closed before every service call.

#[cfg(test)]
mod tests;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use super::routes::Subject;
use crate::dto::envelope::{ApiResponse, PageQuery, PageResponse};
use crate::dto::quota::{
    QuotaGrantAdjustRequest, QuotaGrantCreateRequest, QuotaGrantExtendRequest,
    QuotaGrantResetRequest, QuotaPolicyCreateRequest, QuotaPolicyUpdateRequest,
};
use crate::error::{ApiError, ErrorCode};
use crate::services::quota::QuotaService;
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

#[derive(Debug, Deserialize)]
struct GrantListQuery {
    #[serde(default)]
    workspace_id: Option<Uuid>,
    // Like RouteListQuery, parse numbers directly from URL parameters.
    // Flattening PageQuery buffers them as strings; unknown keys stay ignored.
    page: Option<u32>,
    per_page: Option<u32>,
    q: Option<String>,
    sort: Option<String>,
}

impl GrantListQuery {
    fn into_parts(self) -> (Option<Uuid>, PageQuery) {
        (
            self.workspace_id,
            PageQuery {
                page: self.page,
                per_page: self.per_page,
                q: self.q,
                sort: self.sort,
            },
        )
    }
}

async fn authorize(
    state: &AppState,
    subject: &AuthSubject,
    action: AuthAction,
    owner_id: Option<Uuid>,
) -> Result<(), ApiError> {
    state
        .authorizer
        .authorize(subject, action, AuthResource::Quota, owner_id)
        .await
}

fn ok<T>(data: T) -> Json<ApiResponse<T>> {
    Json(ApiResponse::new(data))
}

/// Policies are global definitions. A grant makes its policy readable by
/// that workspace but conveys no right to edit the shared catalog.
async fn catalog_admin(state: &AppState, subject: &AuthSubject) -> Result<(), ApiError> {
    state
        .authorizer
        .authorize(subject, AuthAction::Admin, AuthResource::System, None)
        .await
}

async fn policy_workspace(
    state: &AppState,
    subject: &AuthSubject,
) -> Result<Option<Uuid>, ApiError> {
    match catalog_admin(state, subject).await {
        Ok(()) => Ok(None),
        Err(err) if err.code == ErrorCode::Forbidden => {
            let workspace = subject.tenant_id.ok_or(err)?;
            authorize(state, subject, AuthAction::Read, Some(workspace)).await?;
            Ok(Some(workspace))
        }
        Err(err) => Err(err),
    }
}

async fn list_policies(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Query(query): Query<PageQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let workspace = policy_workspace(&state, &subject).await?;
    let service = QuotaService::from_state(&state);
    let (items, total) = service.list_policies_for(&query, workspace).await?;
    let body = PageResponse::new(
        items,
        total,
        query.effective_page(),
        query.effective_per_page(),
    );
    Ok(ok(body).into_response())
}

async fn create_policy(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Json(body): Json<QuotaPolicyCreateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    catalog_admin(&state, &subject).await?;
    let service = QuotaService::from_state(&state);
    let created = service.create_policy(&body, Some(subject.user_id)).await?;
    Ok((StatusCode::CREATED, ok(created)).into_response())
}

async fn get_policy(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let workspace = policy_workspace(&state, &subject).await?;
    let service = QuotaService::from_state(&state);
    let policy = service.get_policy_for(id, workspace).await?;
    Ok(ok(policy).into_response())
}

async fn update_policy(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<QuotaPolicyUpdateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    catalog_admin(&state, &subject).await?;
    let service = QuotaService::from_state(&state);
    let updated = service
        .update_policy(id, &body, Some(subject.user_id))
        .await?;
    Ok(ok(updated).into_response())
}

async fn delete_policy(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    catalog_admin(&state, &subject).await?;
    let service = QuotaService::from_state(&state);
    service.delete_policy(id, Some(subject.user_id)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_grants(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Query(query): Query<GrantListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (workspace_id, page) = query.into_parts();
    authorize(&state, &subject, AuthAction::Read, workspace_id).await?;
    let service = QuotaService::from_state(&state);
    let (items, total) = service.list_grants(workspace_id, &page).await?;
    let body = PageResponse::new(
        items,
        total,
        page.effective_page(),
        page.effective_per_page(),
    );
    Ok(ok(body).into_response())
}

async fn create_grant(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Json(body): Json<QuotaGrantCreateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    authorize(
        &state,
        &subject,
        AuthAction::Create,
        Some(body.workspace_id),
    )
    .await?;
    let service = QuotaService::from_state(&state);
    let created = service.create_grant(&body, Some(subject.user_id)).await?;
    Ok((StatusCode::CREATED, ok(created)).into_response())
}

async fn load_grant_authorized(
    state: &AppState,
    subject: &AuthSubject,
    id: Uuid,
    action: AuthAction,
) -> Result<(), ApiError> {
    let service = QuotaService::from_state(state);
    let grant = service.get_grant(id).await?;
    authorize(state, subject, action, Some(grant.workspace_id)).await
}

async fn get_grant(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    load_grant_authorized(&state, &subject, id, AuthAction::Read).await?;
    let service = QuotaService::from_state(&state);
    let grant = service.get_grant(id).await?;
    Ok(ok(grant).into_response())
}

async fn delete_grant(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    load_grant_authorized(&state, &subject, id, AuthAction::Delete).await?;
    let service = QuotaService::from_state(&state);
    service.delete_grant(id, Some(subject.user_id)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn adjust_grant(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<QuotaGrantAdjustRequest>,
) -> Result<impl IntoResponse, ApiError> {
    load_grant_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = QuotaService::from_state(&state);
    let grant = service
        .adjust_grant(id, &body, Some(subject.user_id))
        .await?;
    Ok(ok(grant).into_response())
}

async fn extend_grant(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<QuotaGrantExtendRequest>,
) -> Result<impl IntoResponse, ApiError> {
    load_grant_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = QuotaService::from_state(&state);
    let grant = service
        .extend_grant(id, &body, Some(subject.user_id))
        .await?;
    Ok(ok(grant).into_response())
}

async fn reset_grant(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<QuotaGrantResetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    load_grant_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = QuotaService::from_state(&state);
    let grant = service
        .reset_grant(id, &body, Some(subject.user_id))
        .await?;
    Ok(ok(grant).into_response())
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/quota-policies",
            axum::routing::get(list_policies).post(create_policy),
        )
        .route(
            "/api/v1/quota-policies/{id}",
            axum::routing::get(get_policy)
                .put(update_policy)
                .patch(update_policy)
                .delete(delete_policy),
        )
        .route(
            "/api/v1/quota-grants",
            axum::routing::get(list_grants).post(create_grant),
        )
        .route(
            "/api/v1/quota-grants/{id}",
            axum::routing::get(get_grant).delete(delete_grant),
        )
        .route(
            "/api/v1/quota-grants/{id}/adjust",
            axum::routing::post(adjust_grant),
        )
        .route(
            "/api/v1/quota-grants/{id}/extend",
            axum::routing::post(extend_grant),
        )
        .route(
            "/api/v1/quota-grants/{id}/reset",
            axum::routing::post(reset_grant),
        )
}
