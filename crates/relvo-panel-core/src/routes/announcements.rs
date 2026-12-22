//! Announcement routes backed by the `announcement` table (migration `m0041_ops`).
//! `GET /api/v1/announcements[/{id}]` for authenticated subjects
//! (active window only, own-workspace-or-global visibility) and
//! admin `POST|PUT|PATCH|DELETE` via
//! `PolicyAuthorizer::authorize(Admin, System)` (the
//! `WebSessionAuthorizer` admits only `super_admin` there).
//! Reads deliberately do not call the authorizer with the `System`
//! resource, which that authorizer denies to ordinary users;
//! visibility is enforced server-side from the subject's tenant.
//! `?include_inactive=true` is the admin preview list (all
//! workspaces/windows, admin authorizer required).

#[cfg(test)]
mod tests;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect, Set,
};
use serde::Deserialize;
use uuid::Uuid;

use super::routes::Subject;
use crate::dto::envelope::{ApiResponse, PageQuery, PageResponse};
use crate::dto::ops::{
    AnnouncementCreateRequest, AnnouncementResponse, AnnouncementSeverity,
    AnnouncementUpdateRequest, MAX_ANNOUNCEMENT_BODY_LEN, MAX_ANNOUNCEMENT_TITLE_LEN,
};
use crate::entity::{announcement, workspace};
use crate::error::ApiError;
use crate::services::quota::{map_db, not_found, validation};
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

#[derive(Debug, Deserialize)]
struct AnnListQuery {
    #[serde(default)]
    include_inactive: Option<bool>,
    // Like RouteListQuery, parse numbers directly from URL parameters.
    // Flattening PageQuery buffers them as strings; unknown keys stay ignored.
    page: Option<u32>,
    per_page: Option<u32>,
    q: Option<String>,
    sort: Option<String>,
}

impl AnnListQuery {
    fn into_parts(self) -> (Option<bool>, PageQuery) {
        (
            self.include_inactive,
            PageQuery {
                page: self.page,
                per_page: self.per_page,
                q: self.q,
                sort: self.sort,
            },
        )
    }
}

async fn authorize_admin(state: &AppState, subject: &AuthSubject) -> Result<(), ApiError> {
    state
        .authorizer
        .authorize(subject, AuthAction::Admin, AuthResource::System, None)
        .await
}

fn ok<T>(data: T) -> Json<ApiResponse<T>> {
    Json(ApiResponse::new(data))
}

fn severity_of(raw: &str) -> AnnouncementSeverity {
    match raw {
        "warning" => AnnouncementSeverity::Warning,
        "critical" => AnnouncementSeverity::Critical,
        _ => AnnouncementSeverity::Info,
    }
}

#[must_use]
pub fn to_response(model: &announcement::Model) -> AnnouncementResponse {
    AnnouncementResponse {
        id: model.id,
        workspace_id: model.workspace_id,
        title: model.title.clone(),
        body: model.body.clone(),
        severity: severity_of(&model.severity),
        pinned: model.pinned,
        publish_at: model.publish_at,
        expires_at: model.expires_at,
        created_by: model.created_by,
        created_at: model.created_at,
        updated_at: model.updated_at,
    }
}

fn validate_title_body(title: &str, body: &str) -> Result<(), ApiError> {
    if title.trim().is_empty() {
        return Err(validation("title", "title must not be empty"));
    }
    if title.chars().count() > MAX_ANNOUNCEMENT_TITLE_LEN {
        return Err(validation("title", "title is too long"));
    }
    if body.trim().is_empty() {
        return Err(validation("body", "body must not be empty"));
    }
    if body.chars().count() > MAX_ANNOUNCEMENT_BODY_LEN {
        return Err(validation("body", "body is too long"));
    }
    Ok(())
}

fn validate_window(
    publish_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
) -> Result<(), ApiError> {
    if let Some(exp) = expires_at
        && exp <= publish_at
    {
        return Err(validation("expires_at", "must be after publish_at"));
    }
    Ok(())
}

async fn require_workspace(
    db: &impl sea_orm::ConnectionTrait,
    workspace_id: Option<Uuid>,
) -> Result<(), ApiError> {
    if let Some(ws) = workspace_id
        && workspace::Entity::find_by_id(ws)
            .one(db)
            .await
            .map_err(map_db)?
            .is_none()
    {
        return Err(not_found("workspace", ws));
    }
    Ok(())
}

fn is_visible(model: &announcement::Model, tenant_id: Option<Uuid>, now: DateTime<Utc>) -> bool {
    let in_scope = model.workspace_id.is_none() || model.workspace_id == tenant_id;
    let in_window = model.publish_at <= now && model.expires_at.is_none_or(|exp| exp > now);
    in_scope && in_window
}

async fn list_announcements(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Query(query): Query<AnnListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (include_inactive, page) = query.into_parts();
    let now = Utc::now();
    let mut q = announcement::Entity::find();
    if include_inactive == Some(true) {
        authorize_admin(&state, &subject).await?;
    } else {
        let mut scope = Condition::any().add(announcement::Column::WorkspaceId.is_null());
        if let Some(tenant) = subject.tenant_id {
            scope = scope.add(announcement::Column::WorkspaceId.eq(tenant));
        }
        q = q
            .filter(scope)
            .filter(announcement::Column::PublishAt.lte(now))
            .filter(
                Condition::any()
                    .add(announcement::Column::ExpiresAt.is_null())
                    .add(announcement::Column::ExpiresAt.gt(now)),
            );
    }
    if let Some(search) = &page.q {
        let cond = Condition::any()
            .add(announcement::Column::Title.contains(search.as_str()))
            .add(announcement::Column::Body.contains(search.as_str()));
        q = q.filter(cond);
    }
    let total = q.clone().count(&state.db).await.map_err(map_db)?;
    let rows = q
        .order_by_desc(announcement::Column::Pinned)
        .order_by_desc(announcement::Column::PublishAt)
        .order_by_desc(announcement::Column::CreatedAt)
        .offset(page.offset())
        .limit(u64::from(page.effective_per_page()))
        .all(&state.db)
        .await
        .map_err(map_db)?;
    let body = PageResponse::new(
        rows.iter().map(to_response).collect(),
        total,
        page.effective_page(),
        page.effective_per_page(),
    );
    Ok(ok(body).into_response())
}

async fn get_announcement(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let model = announcement::Entity::find_by_id(id)
        .one(&state.db)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("announcement", id))?;
    if is_visible(&model, subject.tenant_id, Utc::now()) {
        return Ok(ok(to_response(&model)).into_response());
    }
    // Admin preview; ordinary subjects get an undisclosing 404.
    if authorize_admin(&state, &subject).await.is_ok() {
        return Ok(ok(to_response(&model)).into_response());
    }
    Err(not_found("announcement", id))
}

async fn create_announcement(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Json(body): Json<AnnouncementCreateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    authorize_admin(&state, &subject).await?;
    let saved = create_in(&state.db, subject.user_id, body).await?;
    Ok((StatusCode::CREATED, ok(saved)).into_response())
}

/// Validate and store an announcement using the caller's connection.
pub async fn create_in(
    db: &impl sea_orm::ConnectionTrait,
    actor: Uuid,
    body: AnnouncementCreateRequest,
) -> Result<AnnouncementResponse, ApiError> {
    validate_title_body(&body.title, &body.body)?;
    let now = Utc::now();
    let publish_at = body.publish_at.unwrap_or(now);
    validate_window(publish_at, body.expires_at)?;
    require_workspace(db, body.workspace_id).await?;
    let severity = serde_json::to_string(&body.severity)
        .map_err(|_| validation("severity", "unknown severity"))?
        .trim_matches('"')
        .to_owned();
    let model = announcement::ActiveModel {
        id: Set(Uuid::new_v4()),
        workspace_id: Set(body.workspace_id),
        title: Set(body.title),
        body: Set(body.body),
        severity: Set(severity),
        pinned: Set(body.pinned),
        publish_at: Set(publish_at),
        expires_at: Set(body.expires_at),
        created_by: Set(Some(actor)),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(db)
    .await
    .map_err(map_db)?;
    Ok(to_response(&model))
}

async fn update_announcement(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<AnnouncementUpdateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    authorize_admin(&state, &subject).await?;
    Ok(ok(update_in(&state.db, id, body).await?).into_response())
}

pub async fn update_in(
    db: &impl sea_orm::ConnectionTrait,
    id: Uuid,
    body: AnnouncementUpdateRequest,
) -> Result<AnnouncementResponse, ApiError> {
    let model = announcement::Entity::find_by_id(id)
        .one(db)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("announcement", id))?;
    if let Some(title) = &body.title
        && let Some(text) = &body.body
    {
        validate_title_body(title, text)?;
    } else {
        if body.title.is_some() {
            validate_title_body(body.title.as_deref().unwrap_or_default(), &model.body)?;
        }
        if body.body.is_some() {
            validate_title_body(&model.title, body.body.as_deref().unwrap_or_default())?;
        }
    }
    let publish_at = body.publish_at.unwrap_or(model.publish_at);
    let expires_at = match &body.expires_at {
        Some(inner) => *inner,
        None => model.expires_at,
    };
    validate_window(publish_at, expires_at)?;
    if let Some(ws) = body.workspace_id.flatten() {
        require_workspace(db, Some(ws)).await?;
    }
    let mut active: announcement::ActiveModel = model.into();
    if let Some(ws) = body.workspace_id {
        active.workspace_id = Set(ws);
    }
    if let Some(title) = body.title {
        active.title = Set(title);
    }
    if let Some(text) = body.body {
        active.body = Set(text);
    }
    if let Some(severity) = body.severity {
        active.severity = Set(serde_json::to_string(&severity)
            .map_err(|_| validation("severity", "unknown severity"))?
            .trim_matches('"')
            .to_owned());
    }
    if let Some(pinned) = body.pinned {
        active.pinned = Set(pinned);
    }
    if let Some(publish) = body.publish_at {
        active.publish_at = Set(publish);
    }
    if let Some(exp) = body.expires_at {
        active.expires_at = Set(exp);
    }
    active.updated_at = Set(Utc::now());
    let updated = active.update(db).await.map_err(map_db)?;
    Ok(to_response(&updated))
}

async fn delete_announcement(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    authorize_admin(&state, &subject).await?;
    delete_in(&state.db, id).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn delete_in(db: &impl sea_orm::ConnectionTrait, id: Uuid) -> Result<(), ApiError> {
    let deleted = announcement::Entity::delete_by_id(id)
        .exec(db)
        .await
        .map_err(map_db)?;
    if deleted.rows_affected == 0 {
        return Err(not_found("announcement", id));
    }
    Ok(())
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/announcements",
            get(list_announcements).post(create_announcement),
        )
        .route(
            "/api/v1/announcements/{id}",
            get(get_announcement)
                .put(update_announcement)
                .patch(update_announcement)
                .delete(delete_announcement),
        )
}
