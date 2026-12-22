//! Guard externally managed assignments against ordinary CRUD. Extensions
//! prepare their own policy, while the panel owns port locks, storage layout,
//! node invalidation and publication after commit.
use sea_orm::{DatabaseConnection, DatabaseTransaction};
use uuid::Uuid;

use super::{RouteService, helpers, model::input_from_create, ports};
use crate::{
    dto::{
        enums::{NodeOrigin, RouteLifecycleState},
        route::RouteCreateRequest,
    },
    entity::{node, route},
    error::ApiError,
    services::quota::{begin_immediate, conflict},
};

/// A route with externally managed credentials must never be editable
/// through ordinary CRUD, even if a caller removes all hops in one patch.
pub fn ordinary(model: &route::Model) -> Result<(), ApiError> {
    if managed(model) {
        return Err(conflict(
            "use the owning service to change this externally managed route",
        ));
    }
    Ok(())
}

pub(super) fn managed(model: &route::Model) -> bool {
    model.guard_policy_json.external_reservation.is_some()
        || model.hops_json.as_array().is_some_and(|hops| {
            hops.iter().any(|hop| {
                hop["origin"] == "peer" || !hop["grant_id"].is_null() || !hop["proof"].is_null()
            })
        })
}

#[must_use]
pub fn paired(model: &route::Model) -> bool {
    paired_hops(&model.hops_json)
}

pub(crate) fn paired_hops(hops: &serde_json::Value) -> bool {
    hops.as_array()
        .is_some_and(|hops| hops.iter().any(|h| h["origin"] == "peer"))
}

/// Only the locally enrolled endpoint is reserved. Group membership
/// alone never assigns a second node to an existing agreement.
pub fn dedicated_node(model: &route::Model) -> Result<Option<Uuid>, ApiError> {
    if !paired(model) || withdrawn(model) {
        return Ok(None);
    }
    reporter(model).map(Some)
}

pub(crate) fn reporter(model: &route::Model) -> Result<Uuid, ApiError> {
    model
        .guard_policy_json
        .external_reservation
        .as_ref()
        .map(|r| r.reporter)
        .filter(|id| !id.is_nil())
        .ok_or_else(|| ApiError::internal("missing local assignment reporter"))
}

#[must_use]
pub fn withdrawn(model: &route::Model) -> bool {
    model
        .guard_policy_json
        .external_reservation
        .as_ref()
        .is_some_and(|r| r.released)
}

/// Keep the original reporter for late traffic after releasing its socket.
pub fn release_reservation(row: route::Model, local: Uuid) -> Result<route::ActiveModel, ApiError> {
    if !paired(&row) || reporter(&row)? != local {
        return Err(conflict("external assignment changed"));
    }
    let mut guard = row.guard_policy_json.clone();
    let reservation = guard
        .external_reservation
        .as_mut()
        .ok_or_else(|| ApiError::internal("missing external reservation"))?;
    reservation.released = true;
    let mut model: route::ActiveModel = row.into();
    model.guard_policy_json = sea_orm::Set(guard);
    model.lifecycle_state = sea_orm::Set(RouteLifecycleState::Suspended);
    Ok(model)
}

pub async fn begin(db: &DatabaseConnection) -> Result<DatabaseTransaction, ApiError> {
    begin_immediate(db).await
}

#[must_use]
pub fn endpoint(node: &node::Model) -> Option<String> {
    crate::services::node::managed::published(&node.tunnel_endpoint)
}

/// Lock candidates before reading reservations. A preflight must be repeated
/// in the transaction that actually assigns the listener.
pub async fn check_pinned_listener(
    tx: &DatabaseTransaction,
    request: &RouteCreateRequest,
) -> Result<(), ApiError> {
    let group = request
        .ingress_group_id
        .ok_or_else(|| ApiError::bad_request("a group is required"))?;
    let node = request
        .pinned_ingress_node_id
        .ok_or_else(|| ApiError::bad_request("a pinned node is required"))?;
    let nodes = ports::candidate_nodes(tx, group, Some(node)).await?;
    let scope = ports::IngressScope::Pinned(node);
    let existing = ports::load_listeners(tx).await?;
    let input = input_from_create(request);
    let (low, high) = ports::resolve_for_nodes(&input, &existing, None, &nodes, &scope)?;
    ports::check_conflicts(
        &existing,
        None,
        &scope,
        &ports::effective_ip(&request.listen_ip_override),
        request.protocol,
        low,
        high,
    )
}

/// Map an externally validated assignment without committing or publishing it.
/// Ordinary routes must still go through the panel's save-time validation.
pub fn assignment_record(
    id: Uuid,
    local: Uuid,
    request: &RouteCreateRequest,
) -> Result<route::ActiveModel, ApiError> {
    let [hop, tail @ ..] = request.hops.as_slice() else {
        return Err(ApiError::bad_request("external placement required"));
    };
    if hop.origin == NodeOrigin::Local
        || hop.hop_index != 0
        || hop.grant_id.is_none_or(|id| id.is_nil())
        || !hop
            .proof
            .as_ref()
            .is_some_and(|proof| super::scalars::valid_grant_proof(proof.expose()))
        || !(tail.is_empty()
            || matches!(tail,[next] if request.pinned_ingress_node_id.is_none()
            && next.origin == NodeOrigin::Local && next.node_id != hop.node_id && !next.node_id.is_nil()
            && next.grant_id.is_none() && next.proof.is_none() && next.hop_index == 1))
        || local.is_nil()
        || request.pinned_ingress_node_id.unwrap_or(hop.node_id) != local
        || request.pinned_ingress_node_id == Some(hop.node_id)
    {
        return Err(ApiError::bad_request("external placement required"));
    }
    let mut model = helpers::active_from_input(&input_from_create(request), id)?;
    let sea_orm::Set(guard) = &mut model.guard_policy_json else {
        return Err(ApiError::internal("missing assignment guard"));
    };
    guard.external_reservation = Some(super::model::ExternalReservation {
        hold_id: None,
        reporter: local,
        released: false,
    });
    Ok(model)
}

/// Changes only affect a locally enrolled node. A new assignment also
/// starts tracking the node's application status in this transaction.
pub async fn invalidate_node(
    tx: &DatabaseTransaction,
    local: Uuid,
    new_rule: Option<Uuid>,
) -> Result<(), ApiError> {
    helpers::bump_nodes(tx, &[local]).await?;
    if let Some(id) = new_rule {
        crate::services::billing::meta::ensure_billable(tx, &[id]).await?;
        helpers::insert_status_rows(tx, id, &[local]).await?;
    }
    Ok(())
}

impl RouteService {
    pub async fn publish_assignment(&self, model: &route::Model, actor: Option<Uuid>) {
        self.finish(
            model,
            actor,
            if model.lifecycle_state == RouteLifecycleState::Suspended {
                "suspended"
            } else {
                "created"
            },
        )
        .await;
    }
}

/// Release a managed, locally pinned single-hop route. Retain both reporters
/// and their final accounting history, but retire the listener immediately.
pub async fn retire_local(
    tx: &DatabaseTransaction,
    route_id: Uuid,
    credential: Uuid,
) -> Result<(), ApiError> {
    use sea_orm::{ActiveModelTrait, Set};
    let row = super::actions::locked_route(tx, route_id).await?;
    let invalid = || conflict("managed route changed");
    let local = row.pinned_ingress_node_id.ok_or_else(invalid)?;
    let [hop] = row.hops_json.as_array().ok_or_else(invalid)?.as_slice() else {
        return Err(invalid());
    };
    let decode = |field: &str| hop[field].as_str().and_then(|s| s.parse::<Uuid>().ok());
    let next = decode("node_id").ok_or_else(invalid)?;
    if local.is_nil()
        || next.is_nil()
        || local == next
        || credential.is_nil()
        || decode("grant_id") != Some(credential)
        || paired(&row)
    {
        return Err(invalid());
    }
    if withdrawn(&row) {
        return Ok(());
    }
    let mut guard = row.guard_policy_json.clone();
    if guard.external_reservation.is_some() {
        return Err(invalid());
    }
    guard.external_reservation = Some(super::model::ExternalReservation {
        hold_id: None,
        reporter: local,
        released: true,
    });
    let mut active: route::ActiveModel = row.into();
    active.guard_policy_json = Set(guard);
    if active.lifecycle_state.as_ref() != &RouteLifecycleState::SuspendedExtension {
        active.lifecycle_state = Set(RouteLifecycleState::Suspended);
    }
    active.update(tx).await?;
    let mut nodes = [local, next];
    nodes.sort_unstable();
    helpers::bump_nodes(tx, &nodes).await?;
    super::actions::reset_status_rows(tx, route_id, &nodes).await
}
