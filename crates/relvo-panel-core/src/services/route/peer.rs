//! Placement of a single externally authorized hop. Only an installed
//! grant source may turn its opaque commitment into a signed snapshot.
use std::net::SocketAddr;

use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, Set,
};
use uuid::Uuid;

use super::{RouteService, helpers, model::input_from_create, ports};
use crate::{
    dto::{
        enums::{NodeOrigin, Protocol},
        route::RouteCreateRequest,
        route_parts::HopDto,
    },
    entity::{node, node_group, node_group_member, route, workspace},
    error::ApiError,
    services::quota::{QuotaService, begin_immediate, conflict, map_db},
};

/// A route with a remote identity must never be editable through ordinary
/// route CRUD, even if a caller removes all the hops in a single patch.
pub fn ordinary(model: &route::Model) -> Result<(), ApiError> {
    if paired(model) {
        return Err(conflict(
            "use the peer agreement to withdraw or replace this route",
        ));
    }
    Ok(())
}

pub(crate) fn paired(model: &route::Model) -> bool {
    paired_hops(&model.hops_json)
}

pub(crate) fn paired_hops(hops: &serde_json::Value) -> bool {
    hops.as_array()
        .is_some_and(|hops| hops.iter().any(|h| h["origin"] == "peer"))
}

/// Only the locally enrolled endpoint is reserved. Group membership
/// alone never assigns a second node to an existing agreement.
pub(super) fn dedicated_node(model: &route::Model) -> Result<Option<Uuid>, ApiError> {
    if !paired(model) || withdrawn(model) {
        return Ok(None);
    }
    if let Some(id) = model.pinned_ingress_node_id {
        return Ok(Some(id));
    }
    serde_json::from_value::<Uuid>(model.hops_json[0]["node_id"].clone())
        .map(Some)
        .map_err(|_| ApiError::internal("invalid peer placement"))
}

pub(crate) fn withdrawn(model: &route::Model) -> bool {
    paired(model)
        && model
            .metadata
            .as_ref()
            .is_some_and(|m| m["withdrawn"] == true)
}

pub async fn begin(db: &DatabaseConnection) -> Result<DatabaseTransaction, ApiError> {
    begin_immediate(db).await
}

#[must_use]
pub fn endpoint(node: &node::Model) -> Option<String> {
    crate::services::node::managed::published(&node.tunnel_endpoint)
}

/// Validate local resources using the same transaction used to persist
/// the agreement. There is never an enrollment or status row for a peer.
pub async fn dedicated(
    tx: &DatabaseTransaction,
    workspace_id: Uuid,
    group_id: Uuid,
    node_id: Uuid,
    ingress: bool,
) -> Result<node::Model, ApiError> {
    let local = node::Entity::find_by_id(node_id)
        .one(tx)
        .await
        .map_err(map_db)?
        .filter(|n| {
            n.origin == "local"
                && n.peer_grant_id.is_none()
                && matches!(n.status.as_str(), "online" | "offline")
                && n.expires_at.is_none_or(|t| t > Utc::now())
        })
        .ok_or_else(|| ApiError::bad_request("expected an active local node"))?;
    if workspace::Entity::find_by_id(workspace_id)
        .filter(workspace::Column::Status.eq("active"))
        .one(tx)
        .await
        .map_err(map_db)?
        .is_none()
    {
        return Err(ApiError::bad_request("expected an active workspace"));
    }
    let role = if ingress { "ingress" } else { "egress" };
    let groups = node_group_member::Entity::find()
        .filter(node_group_member::Column::NodeId.eq(node_id))
        .all(tx)
        .await
        .map_err(map_db)?;
    if !groups.iter().any(|g| g.group_id == group_id)
        || node_group::Entity::find_by_id(group_id)
            .filter(node_group::Column::Role.is_in([role, "hybrid"]))
            .one(tx)
            .await
            .map_err(map_db)?
            .is_none()
    {
        return Err(ApiError::bad_request("node lacks the requested local role"));
    }
    for row in route::Entity::find().all(tx).await.map_err(map_db)? {
        if paired(&row) {
            if dedicated_node(&row)? == Some(node_id) {
                return Err(conflict("choose a dedicated node without assigned routes"));
            }
            continue;
        }
        let hops = serde_json::from_value::<Vec<HopDto>>(row.hops_json)
            .map_err(|_| ApiError::internal("invalid route placement"))?;
        if row.pinned_ingress_node_id.map_or_else(
            || groups.iter().any(|g| g.group_id == row.ingress_group_id),
            |id| id == node_id,
        ) || hops.iter().any(|h| h.node_id == node_id)
        {
            return Err(conflict("choose a dedicated node without assigned routes"));
        }
    }
    if let Some(policy) = QuotaService::resolve_policy(tx, workspace_id).await? {
        let allowed = if ingress {
            &policy.allowed_ingress_group_ids
        } else {
            &policy.allowed_egress_group_ids
        };
        if !allowed.is_empty() && !allowed.contains(&group_id) {
            return Err(ApiError::forbidden("workspace cannot use this peer group"));
        }
        let existing = ports::load_existing(tx).await?;
        let (count, used) = ports::workspace_usage(&existing, workspace_id, None);
        policy.check_counts(count, used + 1, true)?;
    }
    Ok(local)
}

/// Apply the actual ingress pool, reservations and socket conflict rules
/// to the invitation as well as the final local commit.
pub async fn check_listener(
    tx: &DatabaseTransaction,
    workspace_id: Uuid,
    group_id: Uuid,
    node_id: Uuid,
    listen: SocketAddr,
) -> Result<(), ApiError> {
    let request: RouteCreateRequest = serde_json::from_value(serde_json::json!({
        "workspace_id":workspace_id, "ingress_group_id":group_id,
        "pinned_ingress_node_id":node_id,"protocol":"tcp","matcher_type":"port",
        "matcher_value":listen.port().to_string(),"listen_ip_override":listen.ip().to_string(),
        "targets":[]
    }))
    .map_err(|_| ApiError::internal("invalid peer listener mapping"))?;
    let nodes = ports::candidate_nodes(tx, group_id, Some(node_id)).await?;
    let scope = ports::IngressScope::Pinned(node_id);
    let existing = ports::load_listeners(tx).await?;
    let (low, high) = ports::resolve_for_nodes(
        &input_from_create(&request),
        &existing,
        None,
        &nodes,
        &scope,
    )?;
    ports::check_conflicts(
        &existing,
        None,
        &scope,
        &listen.ip().to_canonical().to_string(),
        Protocol::Tcp,
        low,
        high,
    )
}

pub async fn insert(
    tx: &DatabaseTransaction,
    id: Uuid,
    local: Uuid,
    req: &RouteCreateRequest,
) -> Result<route::Model, ApiError> {
    let [hop] = req.hops.as_slice() else {
        return Err(ApiError::bad_request("missing peer hop"));
    };
    if hop.origin != NodeOrigin::Peer
        || req.protocol != Protocol::Tcp
        || hop.grant_id.is_none()
        || hop.proof.is_none()
        || req.targets.len() != 1
        || (local != hop.node_id && req.pinned_ingress_node_id != Some(local))
    {
        return Err(ApiError::bad_request("invalid peer placement"));
    }
    let input = input_from_create(req);
    let model = helpers::active_from_input(&input, id)?
        .insert(tx)
        .await
        .map_err(map_db)?;
    helpers::bump_nodes(tx, &[local]).await?;
    helpers::insert_status_rows(tx, id, &[local]).await?;
    Ok(model)
}

/// Keep the billing history when the agreement is closed. Its socket can
/// be reused immediately, but the same agreement can never be resumed.
pub async fn withdraw(
    tx: &DatabaseTransaction,
    id: Uuid,
    local: Uuid,
) -> Result<Option<route::Model>, ApiError> {
    helpers::bump_nodes(tx, &[local]).await?;
    let Some(row) = route::Entity::find_by_id(id)
        .one(tx)
        .await
        .map_err(map_db)?
    else {
        return Ok(None);
    };
    if !paired(&row) {
        return Err(conflict("peer route was replaced"));
    }
    let mut metadata = row.metadata.clone().unwrap_or_default();
    if let Some(fields) = metadata.as_object_mut() {
        fields.insert("withdrawn".to_owned(), true.into());
    } else {
        metadata = serde_json::json!({"withdrawn":true});
    }
    let mut model: route::ActiveModel = row.into();
    model.lifecycle_state = Set(crate::dto::enums::RouteLifecycleState::Suspended);
    model.metadata = Set(Some(metadata));
    Ok(Some(model.update(tx).await.map_err(map_db)?))
}

impl RouteService {
    pub async fn publish_peer(&self, model: &route::Model, actor: Option<Uuid>) {
        self.finish(
            model,
            actor,
            if withdrawn(model) {
                "suspended"
            } else {
                "created"
            },
        )
        .await;
    }
}
