//! Node-local user buckets. The durable policy references existing users
//! and nodes, independent of any editable account or route metadata.
use axum::{
    Extension, Json,
    extract::{Path, State},
};
use sea_orm::ExprTrait;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set, prelude::Expr};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    dto::ApiResponse,
    entity::{node, node_user_rate, user},
    error::ApiError,
    services::quota::{begin_immediate, validation},
    state::AppState,
    traits::{AuthAction, AuthSubject, PanelEvent},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeUserRate {
    /// Bits per second. Zero removes the aggregate upload limit.
    pub upload_bps: i64,
    /// Bits per second. Zero removes the aggregate download limit.
    pub download_bps: i64,
}

async fn validate(db: &impl ConnectionTrait, id: Uuid, user_id: Uuid) -> Result<(), ApiError> {
    if node::Entity::find_by_id(id).one(db).await?.is_none() {
        return Err(ApiError::not_found("node not found"));
    }
    if user::Entity::find_by_id(user_id).one(db).await?.is_none() {
        return Err(ApiError::not_found("user not found"));
    }
    Ok(())
}

#[utoipa::path(get, path="/api/v1/nodes/{id}/user-rates/{user_id}",
    params(("id"=Uuid,Path),("user_id"=Uuid,Path)),
    responses((status=200,description="Directional limits for one user at this node",body=ApiResponse<NodeUserRate>)))]
pub async fn get(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<ApiResponse<NodeUserRate>>, ApiError> {
    super::handlers::authorize(&state, subject.as_ref(), AuthAction::Admin).await?;
    validate(&state.db, id, user_id).await?;
    let saved = node_user_rate::Entity::find_by_id((id, user_id))
        .one(&state.db)
        .await?;
    Ok(Json(ApiResponse::new(
        saved
            .map(|rate| NodeUserRate {
                upload_bps: rate.upload_bps,
                download_bps: rate.download_bps,
            })
            .unwrap_or_default(),
    )))
}

#[utoipa::path(put, path="/api/v1/nodes/{id}/user-rates/{user_id}",
    params(("id"=Uuid,Path),("user_id"=Uuid,Path)),
    request_body=NodeUserRate,
    responses((status=200,description="Set or clear directional limits for one user at this node",body=ApiResponse<NodeUserRate>)))]
pub async fn set(
    State(state): State<AppState>,
    subject: Option<Extension<AuthSubject>>,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
    Json(rate): Json<NodeUserRate>,
) -> Result<Json<ApiResponse<NodeUserRate>>, ApiError> {
    super::handlers::authorize(&state, subject.as_ref(), AuthAction::Admin).await?;
    for (field, value) in [
        ("upload_bps", rate.upload_bps),
        ("download_bps", rate.download_bps),
    ] {
        if value < 0 || value % 8 != 0 {
            return Err(validation(
                field,
                "expected zero or a positive multiple of eight bits/s",
            ));
        }
    }
    let tx = begin_immediate(&state.db).await?;
    let result = node::Entity::update_many()
        .col_expr(
            node::Column::ConfigVersion,
            Expr::col(node::Column::ConfigVersion).add(1_i64),
        )
        .filter(node::Column::Id.eq(id))
        .exec(&tx)
        .await?;
    if result.rows_affected == 0 {
        return Err(ApiError::not_found("node not found"));
    }
    validate(&tx, id, user_id).await?;
    node_user_rate::Entity::delete_by_id((id, user_id))
        .exec(&tx)
        .await?;
    if rate != NodeUserRate::default() {
        node_user_rate::Entity::insert(node_user_rate::ActiveModel {
            node_id: Set(id),
            user_id: Set(user_id),
            upload_bps: Set(rate.upload_bps),
            download_bps: Set(rate.download_bps),
        })
        .exec(&tx)
        .await?;
    }
    tx.commit().await?;
    state
        .config_version
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let change = PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: "config.views_changed".into(),
        actor_id: subject.map(|s| s.0.user_id),
        occurred_at_unix: chrono::Utc::now().timestamp(),
        payload: serde_json::json!({"node_id":id,"user_id":user_id}),
    };
    if let Err(error) = state.event_bus.publish(change).await {
        tracing::warn!(%id,%error,"user rate publication pending reconnect");
    }
    Ok(Json(ApiResponse::new(rate)))
}
