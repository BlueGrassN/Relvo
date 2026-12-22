//! Node-group HTTP handlers. Same auth/envelope conventions as
//! `routes::nodes`; groups are global resources (`owner_id = None`).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use uuid::Uuid;

use crate::dto::{
    ApiResponse, NodeGroupCreateRequest, NodeGroupMemberDto, NodeGroupMembersRequest,
    NodeGroupPortsQuery, NodeGroupPortsResponse, NodeGroupResponse, NodeGroupUpdateRequest,
    PageQuery, PageResponse,
};
use crate::error::ApiError;
use crate::services::node_group::{NodeGroupService, sources::GroupSources};
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

async fn authorize(
    state: &AppState,
    subject: Option<&Extension<AuthSubject>>,
    action: AuthAction,
) -> Result<(), ApiError> {
    let Some(Extension(subject)) = subject else {
        return Err(ApiError::unauthorized("authentication required"));
    };
    state
        .authorizer
        .authorize(subject, action, AuthResource::NodeGroup, None)
        .await
}

fn service(state: &AppState) -> NodeGroupService {
    NodeGroupService::from_state(state)
}

pub async fn list_groups(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Query(page): Query<PageQuery>,
) -> Result<Json<ApiResponse<PageResponse<NodeGroupResponse>>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Read).await?;
    let data = service(&state).list_groups(&page).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn create_group(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Json(body): Json<NodeGroupCreateRequest>,
) -> Result<(StatusCode, Json<ApiResponse<NodeGroupResponse>>), ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Create).await?;
    let data = service(&state).create_group(body).await?;
    Ok((StatusCode::CREATED, Json(ApiResponse::new(data))))
}

pub async fn get_group(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<NodeGroupResponse>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Read).await?;
    let data = service(&state).get_group(id).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn group_ports(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    Query(query): Query<NodeGroupPortsQuery>,
) -> Result<Json<ApiResponse<NodeGroupPortsResponse>>, ApiError> {
    let Extension(subject) =
        subject.ok_or_else(|| ApiError::unauthorized("authentication required"))?;
    for resource in [AuthResource::NodeGroup, AuthResource::Node] {
        state
            .authorizer
            .authorize(&subject, AuthAction::Read, resource, None)
            .await?;
    }
    let nodes = crate::services::node::NodeService::from_state(&state);
    let data = crate::services::route::ports::group_ports(&nodes, id, query).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn update_group(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    Json(body): Json<NodeGroupUpdateRequest>,
) -> Result<Json<ApiResponse<NodeGroupResponse>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    let data = service(&state).update_group(id, body).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn delete_group(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Delete).await?;
    service(&state).delete_group(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_members(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<Vec<NodeGroupMemberDto>>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Read).await?;
    let data = service(&state).list_members(id).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn add_member(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    Json(body): Json<NodeGroupMemberDto>,
) -> Result<(StatusCode, Json<ApiResponse<NodeGroupMemberDto>>), ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    let data = service(&state).add_member(id, body).await?;
    Ok((StatusCode::CREATED, Json(ApiResponse::new(data))))
}

pub async fn replace_members(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    Json(body): Json<NodeGroupMembersRequest>,
) -> Result<Json<ApiResponse<Vec<NodeGroupMemberDto>>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    let data = service(&state).replace_members(id, body).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn remove_member(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path((group_id, node_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    service(&state).remove_member(group_id, node_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A policy can contain administrative network addresses. Limit both reads
/// and writes to operators who can update this node group.
pub async fn get_sources(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<GroupSources>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    Ok(Json(ApiResponse::new(service(&state).sources(id).await?)))
}

pub async fn set_sources(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    Json(body): Json<GroupSources>,
) -> Result<Json<ApiResponse<GroupSources>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    Ok(Json(ApiResponse::new(
        service(&state).set_sources(id, body).await?,
    )))
}
