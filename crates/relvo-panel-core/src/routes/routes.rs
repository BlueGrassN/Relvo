//! Route HTTP handlers: `/api/v1/routes` CRUD, batch,
//! lifecycle/traffic actions and node-status queries.
//! Responses use the frozen `ApiResponse` envelope; errors are the
//! frozen `ApiError` (`409` port conflict, `402` cap exceeded,
//! `400` validation). Auth: an `AuthSubject` extension (inserted by
//! the auth middleware or directly by tests) is checked
//! via `state.authorizer` before every service call, fail-closed.

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::IntoResponse;
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use crate::dto::envelope::{ApiResponse, PageQuery, PageResponse};
use crate::dto::route::{
    RouteCreateRequest, RouteExtendRequest, RouteResponse, RouteUpdateRequest, TrafficAdjustRequest,
};
use crate::error::ApiError;
use crate::services::route::{RouteFilter, RouteService};
use crate::state::AppState;

mod batch;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

/// Authenticated subject, supplied as an axum extension by the auth
/// middleware. A missing subject fails closed with `401`.
pub struct Subject(pub AuthSubject);

impl FromRequestParts<AppState> for Subject {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // axum 0.8 requires an async extractor; there is no I/O to
        // await, so yield once to keep the future honest.
        tokio::task::yield_now().await;
        parts
            .extensions
            .get::<AuthSubject>()
            .cloned()
            .map(Subject)
            .ok_or_else(|| ApiError::unauthorized("authentication required"))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteListQuery {
    #[serde(default)]
    workspace_id: Option<Uuid>,
    // Keep these wire fields flat: a serde-flattened PageQuery buffers
    // URL parameters as strings and cannot deserialize numeric page values.
    page: Option<u32>,
    per_page: Option<u32>,
    q: Option<String>,
    sort: Option<String>,
    protocol: Option<crate::dto::enums::Protocol>,
    lifecycle_state: Option<crate::dto::enums::RouteLifecycleState>,
}

impl RouteListQuery {
    fn into_parts(self) -> (Option<Uuid>, PageQuery, RouteFilter) {
        (
            self.workspace_id,
            PageQuery {
                page: self.page,
                per_page: self.per_page,
                q: self.q,
                sort: self.sort,
            },
            RouteFilter {
                protocol: self.protocol,
                lifecycle_state: self.lifecycle_state,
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
        .authorize(subject, action, AuthResource::Route, owner_id)
        .await
}

fn ok<T>(data: T) -> Json<ApiResponse<T>> {
    Json(ApiResponse::new(data))
}

async fn list_routes(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Query(query): Query<RouteListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let (workspace_id, page, filter) = query.into_parts();
    let service = RouteService::from_state(&state);
    let (items, total) = service
        .list_authorized(
            state.authorizer.as_ref(),
            &subject,
            workspace_id,
            &page,
            filter,
        )
        .await?;
    let body = PageResponse::new(
        items,
        total,
        page.effective_page(),
        page.effective_per_page(),
    );
    Ok(ok(body).into_response())
}

async fn preview_create(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Json(body): Json<RouteCreateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let service = RouteService::from_state(&state);
    Ok(ok(service
        .preview_create(state.authorizer.as_ref(), &subject, &body)
        .await?))
}

async fn preview_update(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<RouteUpdateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = RouteService::from_state(&state);
    Ok(ok(service
        .preview_update(state.authorizer.as_ref(), &subject, id, &body)
        .await?))
}

async fn create_route(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Json(body): Json<RouteCreateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let service = RouteService::from_state(&state);
    let created = service
        .create_authorized(state.authorizer.as_ref(), &subject, &body)
        .await?;
    Ok((StatusCode::CREATED, ok(created)).into_response())
}

async fn get_route(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let service = RouteService::from_state(&state);
    let route = service.get(id).await?;
    authorize(&state, &subject, AuthAction::Read, Some(route.workspace_id)).await?;
    Ok(ok(route).into_response())
}

async fn load_authorized(
    state: &AppState,
    subject: &AuthSubject,
    id: Uuid,
    action: AuthAction,
) -> Result<RouteResponse, ApiError> {
    let service = RouteService::from_state(state);
    let route = service.get(id).await?;
    authorize(state, subject, action, Some(route.workspace_id)).await?;
    Ok(route)
}

async fn update_route(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<RouteUpdateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = RouteService::from_state(&state);
    let updated = service.update(id, &body, Some(subject.user_id)).await?;
    Ok(ok(updated).into_response())
}

async fn delete_route(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Delete).await?;
    let service = RouteService::from_state(&state);
    service.delete(id, Some(subject.user_id)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn suspend_route(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = RouteService::from_state(&state);
    let route = service.suspend(id, Some(subject.user_id)).await?;
    Ok(ok(route).into_response())
}

async fn resume_route(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = RouteService::from_state(&state);
    let route = service.resume(id, Some(subject.user_id)).await?;
    Ok(ok(route).into_response())
}

async fn adjust_traffic(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<TrafficAdjustRequest>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = RouteService::from_state(&state);
    let route = service
        .adjust_traffic(id, &body, Some(subject.user_id))
        .await?;
    Ok(ok(route).into_response())
}

async fn extend_route(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
    Json(body): Json<RouteExtendRequest>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Update).await?;
    let service = RouteService::from_state(&state);
    let route = service.extend(id, &body, Some(subject.user_id)).await?;
    Ok(ok(route).into_response())
}

async fn route_node_status(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    load_authorized(&state, &subject, id, AuthAction::Read).await?;
    let service = RouteService::from_state(&state);
    let rows = service.node_status(id).await?;
    Ok(ok(rows).into_response())
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/routes",
            axum::routing::get(list_routes).post(create_route),
        )
        .route(
            "/api/v1/routes/preview",
            axum::routing::post(preview_create),
        )
        .route(
            "/api/v1/routes/{id}/preview",
            axum::routing::post(preview_update),
        )
        .route(
            "/api/v1/routes/batch",
            axum::routing::post(batch::batch_routes),
        )
        .route(
            "/api/v1/routes/{id}",
            axum::routing::get(get_route)
                .put(update_route)
                .patch(update_route)
                .delete(delete_route),
        )
        .route(
            "/api/v1/routes/{id}/suspend",
            axum::routing::post(suspend_route),
        )
        .route(
            "/api/v1/routes/{id}/resume",
            axum::routing::post(resume_route),
        )
        .route(
            "/api/v1/routes/{id}/traffic/adjust",
            axum::routing::post(adjust_traffic),
        )
        .route(
            "/api/v1/routes/{id}/extend",
            axum::routing::post(extend_route),
        )
        .route(
            "/api/v1/routes/{id}/status",
            axum::routing::get(route_node_status),
        )
}
