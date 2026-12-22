//! Node HTTP handlers read `AuthSubject` from the session middleware's
//! `Extension`. A missing subject returns `401` and a denied policy
//! returns the original `ApiError`.
//! Nodes are global resources, so `owner_id` is always `None`.
//! Success bodies use the frozen `ApiResponse<T>` envelope; error
//! bodies are the frozen `ApiErrorBody`. The agent-facing
//! `POST /enroll` route is defined separately in `routes::enroll`.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dto::{
    ApiResponse, EnrollTokenCreateRequest, NodeCreateRequest, NodeDrainRequest, NodeResponse,
    NodeUpdateRequest, PageQuery, PageResponse,
};
use crate::error::{ApiError, ErrorCode};
use crate::hub::Hub;
use crate::services::auth::sha256::hex_decode;
use crate::services::node::NodeService;
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject, PanelEvent};

pub(super) async fn authorize(
    state: &AppState,
    subject: Option<&Extension<AuthSubject>>,
    action: AuthAction,
) -> Result<(), ApiError> {
    let Some(Extension(subject)) = subject else {
        return Err(ApiError::unauthorized("authentication required"));
    };
    state
        .authorizer
        .authorize(subject, action, AuthResource::Node, None)
        .await
}

fn service(state: &AppState) -> NodeService {
    NodeService::from_state(state)
}

/// Publish a `node.status_changed` event so the hub pump re-pushes
/// the node's snapshot (drain/paused encode as `SuspendedQuota`
/// rules in `snapshot_db`). Fire-and-forget like every panel
/// event: a publish failure never fails the admin action —
/// reconnect/resume resyncs the agent regardless.
async fn publish_node_status(state: &AppState, actor: Option<Uuid>, id: Uuid, status: &str) {
    let event = PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: "node.status_changed".to_owned(),
        actor_id: actor,
        payload: serde_json::json!({ "node_id": id.to_string(), "status": status }),
        occurred_at_unix: chrono::Utc::now().timestamp(),
    };
    if let Err(err) = state.event_bus.publish(event).await {
        tracing::warn!(node_id = %id, error = %err, "node status event publish failed");
    }
}

fn actor_of(subject: Option<&Extension<AuthSubject>>) -> Option<Uuid> {
    subject.as_ref().map(|Extension(s)| s.user_id)
}

pub async fn list_nodes(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Query(page): Query<PageQuery>,
) -> Result<Json<ApiResponse<PageResponse<NodeResponse>>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Read).await?;
    let data = service(&state).list_nodes(&page).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn create_node(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Json(body): Json<NodeCreateRequest>,
) -> Result<(StatusCode, Json<ApiResponse<NodeResponse>>), ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Create).await?;
    if crate::services::node::managed::requested(&body.tunnel_endpoint) {
        let Some(Extension(subject)) = subject.as_ref() else {
            return Err(ApiError::unauthorized("authentication required"));
        };
        for action in [AuthAction::Create, AuthAction::Update] {
            state
                .authorizer
                .authorize(subject, action, AuthResource::NodeGroup, None)
                .await?;
        }
    }
    let data = service(&state).create_node(body).await?;
    Ok((StatusCode::CREATED, Json(ApiResponse::new(data))))
}

pub async fn get_node(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<NodeResponse>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Read).await?;
    let data = service(&state).get_node(id).await?;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn update_node(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    Json(body): Json<NodeUpdateRequest>,
) -> Result<Json<ApiResponse<NodeResponse>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    // A changed listener may revoke both the egress assignment and
    // another agent's upstream, even if status and identity are unchanged.
    // A policy change can remove a no_new gate without any persistent
    // status change (including a switch to alert while still over quota).
    let topology_changed = body.status.is_some()
        || body.ed25519_pubkey.is_some()
        || body.tunnel_endpoint.is_some()
        || NodeService::changes_quota(&body);
    let data = service(&state)
        .update_node_with_bus(id, body, Some(state.event_bus.as_ref()))
        .await?;
    if topology_changed {
        publish_node_status(
            &state,
            actor_of(subject.as_ref()),
            id,
            crate::services::node::validate::status_to_str(data.status),
        )
        .await;
    }
    Ok(Json(ApiResponse::new(data)))
}

pub async fn delete_node(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Delete).await?;
    service(&state).delete_node(id).await?;
    publish_node_status(&state, actor_of(subject.as_ref()), id, "deleted").await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn drain_node(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    _body: Option<Json<NodeDrainRequest>>,
) -> Result<Json<ApiResponse<NodeResponse>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    let actor = actor_of(subject.as_ref());
    let data = service(&state).drain_node(id).await?;
    publish_node_status(&state, actor, id, "drain").await;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn resume_node(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<NodeResponse>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    let actor = actor_of(subject.as_ref());
    let data = service(&state).resume_node(id).await?;
    publish_node_status(&state, actor, id, "offline").await;
    Ok(Json(ApiResponse::new(data)))
}

pub async fn issue_enroll_token(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    install_base: Option<Extension<super::PublicInstallBase>>,
    Path(id): Path<Uuid>,
    Json(body): Json<EnrollTokenCreateRequest>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Create).await?;
    if state.control_endpoints().is_empty() {
        return Err(ApiError::bad_request(
            "Configure the Agent connection address first",
        ));
    }
    let base = install_base.as_ref().map(|Extension(base)| base.0.as_str());
    let data = service(&state)
        .issue_enroll_token_at(id, &body, base)
        .await?;
    Ok((
        StatusCode::CREATED,
        [(axum::http::header::CACHE_CONTROL, "private, no-store")],
        Json(ApiResponse::new(data)),
    ))
}

/// `POST /api/v1/nodes/{id}/cert-revoke` request body.
#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CertRevokeRequest {
    pub serial_hex: String,
}

/// Revoke outcome: CRL `version` after the bump, the normalized
/// `serial_hex`, and whether the CRL was pushed to connected
/// agents. `pushed` is true ONLY when the fresh CRL was delivered
/// to every connected agent and at least one agent was connected
/// (`delivered > 0 && delivered == connected`): `false` when no
/// hub extension is wired, when zero agents are connected, or
/// when any delivery failed. The revoke is still persisted in
/// every case; agents catch up on resume/heartbeat.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct CertRevokeResponse {
    pub version: u64,
    pub serial_hex: String,
    pub pushed: bool,
}

/// Admin cert-revoke trigger: validate the serial shape, persist
/// the revocation through `CaService` (CRL version bump), then
/// broadcast the fresh CRL via the hub when an
/// `Extension<Arc<Hub>>` is wired (panel router build supplies
/// it, like agent-ws). Absent extension or a failed broadcast
/// still succeeds with `pushed: false` — the persisted CRL is
/// the authority, delivery paths (session resume, heartbeat
/// catch-up) converge agents. Sibling node handlers carry no
/// audit-log helper, so none is used here (the CA service
/// warn-logs the publication itself).
pub async fn cert_revoke_node(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path(id): Path<Uuid>,
    hub: Option<Extension<Arc<Hub>>>,
    Json(body): Json<CertRevokeRequest>,
) -> Result<Json<ApiResponse<CertRevokeResponse>>, ApiError> {
    authorize(&state, subject.as_ref(), AuthAction::Update).await?;
    // The path node must exist, like every sibling node action.
    service(&state).get_node(id).await?;
    let norm = body.serial_hex.trim().to_lowercase();
    if norm.is_empty() || !norm.len().is_multiple_of(2) || hex_decode(&norm).is_none() {
        let mut err = ApiError::new(
            ErrorCode::ValidationFailed,
            "serial_hex must be non-empty even-length hex",
        );
        err.params
            .insert("field".to_owned(), "serial_hex".to_owned());
        return Err(err);
    }
    let Some(ca) = &state.ca_service else {
        return Err(ApiError::internal("CA service not configured"));
    };
    let outcome = ca.revoke_serial(&norm).await?;
    let version = outcome.crl_update.crl_version;
    let pushed = if let Some(Extension(hub)) = &hub {
        match hub.notify_crl_changed().await {
            // Honest delivery semantics: claiming `pushed` on an
            // empty broadcast (zero connected agents) or on a
            // partial one would tell the operator every agent has
            // the revocation when none/some do.
            Ok((delivered, connected)) => delivered > 0 && delivered == connected,
            Err(err) => {
                tracing::warn!(node_id = %id, error = %err, "cert revoke persisted; CRL push failed");
                false
            }
        }
    } else {
        tracing::warn!(node_id = %id, "cert revoke persisted without hub extension; CRL push skipped");
        false
    };
    Ok(Json(ApiResponse::new(CertRevokeResponse {
        version,
        serial_hex: norm,
        pushed,
    })))
}
