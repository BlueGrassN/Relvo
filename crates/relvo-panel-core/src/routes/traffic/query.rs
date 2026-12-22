//! Rollup read endpoints with `Billing/Read` authorization.
//!
//! Auth seam (fail-closed): handlers require an `AuthSubject`
//! extension from the panel auth middleware and authorize through
//! `AppState.authorizer` before any query runs.
//!
//! ## Owner scoping
//! - Route rollups: `owner_id` is the route's **workspace id**
//!   (resolved from the route row), so per-workspace authorizers
//!   can scope non-admin readers to their own workspace.
//! - Node rollups: nodes have no owner, so they are
//!   **operator-only** — subjects with `role == "super_admin"`
//!   only (fail-closed `Forbidden` for everyone else), authorized
//!   with `owner_id = None`.
//!
//! No panel-wide auth is invented here.

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::dto::billing::{
    InterfaceTrafficResponse, NodeTrafficRollupResponse, TrafficRollupQuery, TrafficRollupResponse,
};
use crate::dto::enums::BucketType;
use crate::dto::envelope::{ApiResponse, PageQuery, PageResponse};
use crate::error::ApiError;
use crate::services::rollup::RollupService;
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

fn authenticate(authenticated: Option<&Extension<AuthSubject>>) -> Result<&AuthSubject, ApiError> {
    authenticated
        .map(|Extension(subject)| subject)
        .ok_or_else(|| ApiError::unauthorized("authentication required"))
}

async fn authorize_read(
    state: &AppState,
    subject: &AuthSubject,
    owner_id: Option<Uuid>,
) -> Result<(), ApiError> {
    state
        .authorizer
        .authorize(subject, AuthAction::Read, AuthResource::Billing, owner_id)
        .await
}

/// Combined list query: `TrafficRollupQuery` has no pagination
/// fields and `PageQuery` is `deny_unknown_fields`, so the two
/// DTOs cannot be extracted as separate `Query`s.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollupListQuery {
    #[serde(default)]
    pub bucket_type: Option<BucketType>,
    #[serde(default)]
    pub from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub to: Option<DateTime<Utc>>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

impl RollupListQuery {
    fn rollup_query(&self) -> TrafficRollupQuery {
        TrafficRollupQuery {
            bucket_type: self.bucket_type,
            from: self.from,
            to: self.to,
        }
    }
    fn page_query(&self) -> PageQuery {
        PageQuery {
            page: self.page,
            per_page: self.per_page,
            q: None,
            sort: None,
        }
    }
}

/// `GET /traffic/routes/{route_id}/rollups`
pub async fn get_route_rollups(
    State(state): State<AppState>,
    authenticated: Option<Extension<AuthSubject>>,
    Path(route_id): Path<Uuid>,
    Query(list): Query<RollupListQuery>,
) -> Result<Json<ApiResponse<PageResponse<TrafficRollupResponse>>>, ApiError> {
    let subject = authenticate(authenticated.as_ref())?;
    let service = RollupService::new(state.db.clone());
    let workspace_id = service
        .route_workspace_id(route_id)
        .await?
        .ok_or_else(|| ApiError::not_found("route not found"))?;
    authorize_read(&state, subject, Some(workspace_id)).await?;
    let page = list.page_query();
    let rows = service
        .route_rollups(route_id, &list.rollup_query())
        .await?;
    let total = rows.len();
    let offset = usize::try_from(page.offset()).unwrap_or(usize::MAX);
    let per_page = usize::try_from(page.effective_per_page()).unwrap_or(usize::MAX);
    let items: Vec<_> = rows.into_iter().skip(offset).take(per_page).collect();
    Ok(Json(ApiResponse::new(PageResponse::new(
        items,
        u64::try_from(total).unwrap_or(u64::MAX),
        page.effective_page(),
        page.effective_per_page(),
    ))))
}

async fn operator_service(
    state: &AppState,
    auth: Option<&Extension<AuthSubject>>,
    node_id: Uuid,
) -> Result<RollupService, ApiError> {
    let subject = authenticate(auth)?;
    if subject.role != "super_admin" {
        return Err(ApiError::forbidden(
            "node traffic rollups are operator-only",
        ));
    }
    authorize_read(state, subject, None).await?;
    let service = RollupService::new(state.db.clone());
    if !service.node_exists(node_id).await? {
        return Err(ApiError::not_found("node not found"));
    }
    Ok(service)
}

/// `GET /traffic/nodes/{node_id}/interfaces`. Includes other processes in
/// the host namespace and therefore requires the same operator role.
pub async fn get_interface_rollups(
    State(state): State<AppState>,
    authenticated: Option<Extension<AuthSubject>>,
    Path(node_id): Path<Uuid>,
    Query(list): Query<RollupListQuery>,
) -> Result<Json<ApiResponse<PageResponse<InterfaceTrafficResponse>>>, ApiError> {
    let service = operator_service(&state, authenticated.as_ref(), node_id).await?;
    let rows = service
        .interface_rollups(node_id, &list.rollup_query(), &list.page_query())
        .await?;
    Ok(Json(ApiResponse::new(rows)))
}

/// `GET /traffic/nodes/{node_id}/rollups`
pub async fn get_node_rollups(
    State(state): State<AppState>,
    authenticated: Option<Extension<AuthSubject>>,
    Path(node_id): Path<Uuid>,
    Query(list): Query<RollupListQuery>,
) -> Result<Json<ApiResponse<PageResponse<NodeTrafficRollupResponse>>>, ApiError> {
    let service = operator_service(&state, authenticated.as_ref(), node_id).await?;
    let page = list.page_query();
    let rows = service.node_rollups(node_id, &list.rollup_query()).await?;
    let total = rows.len();
    let offset = usize::try_from(page.offset()).unwrap_or(usize::MAX);
    let per_page = usize::try_from(page.effective_per_page()).unwrap_or(usize::MAX);
    let items: Vec<_> = rows.into_iter().skip(offset).take(per_page).collect();
    Ok(Json(ApiResponse::new(PageResponse::new(
        items,
        u64::try_from(total).unwrap_or(u64::MAX),
        page.effective_page(),
        page.effective_per_page(),
    ))))
}
