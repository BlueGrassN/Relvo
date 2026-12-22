//! Transactional batch operations on existing routes.
//!
//! Atomic mode runs every item inside ONE `BEGIN IMMEDIATE`
//! transaction using the route service's transaction-scoped helpers.
//! For each item, the service re-reads the route, calls `apply_patch`
//! and `prepare`, writes the result, increments `config_version` for
//! the union of old and new affected nodes, and retains status rows. Any
//! item failure drops the transaction uncommitted (zero rows, zero
//! node bumps). Only after commit are side effects published: one
//! global `config_version` bump, billing-cache sync per changed
//! route, and one `route.changed` event per changed route.
//! `best_effort` runs the same per-item txn body individually.
//! Rate limits share the single-edit patch semantics.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use chrono::Utc;
use uuid::Uuid;

use super::endpoint::{Egress, switch_error};
use crate::dto::enums::TunnelDirection;
use crate::dto::ops::{BatchOpKind, BatchOpsRequest};
use crate::dto::route::RouteUpdateRequest;
use crate::entity::route;
use crate::error::ApiError;
use crate::services::quota::{begin_immediate, map_db, validation};
use crate::services::route::RouteService;
use crate::services::route::actions::Transition;
use crate::services::route::helpers::sync_cache;
use crate::services::route::model::RouteInput;
use crate::services::route::patch::apply_patch;
use crate::state::AppState;
use crate::traits::PanelEvent;

fn action_name(op: BatchOpKind) -> &'static str {
    match op {
        BatchOpKind::Suspend => "suspended",
        BatchOpKind::Resume => "resumed",
        BatchOpKind::SetRateLimit => "batch_rate_limit",
        _ => "updated",
    }
}

async fn finish_committed(state: &AppState, models: &[route::Model], action: &str, actor_id: Uuid) {
    if models.is_empty() {
        return;
    }
    state.config_version.fetch_add(1, Ordering::SeqCst);
    sync_cache(&state.rule_billing_cache, &state.db, models).await;
    for model in models {
        let event = PanelEvent {
            event_id: Uuid::new_v4(),
            event_type: "route.changed".to_owned(),
            actor_id: Some(actor_id),
            payload: serde_json::json!({
                "route_id": model.id,
                "workspace_id": model.workspace_id,
                "action": action,
                "lifecycle_state": model.lifecycle_state,
            }),
            occurred_at_unix: Utc::now().timestamp(),
        };
        if let Err(err) = state.event_bus.publish(event).await {
            tracing::warn!(error = %err, action, "route event publish failed");
        }
    }
}

fn build_patch(
    req: &BatchOpsRequest,
    input: &RouteInput,
    route_id: Uuid,
    sort_map: &HashMap<Uuid, i32>,
    derived_group: Option<Uuid>,
    destination: Option<&Egress>,
) -> Result<RouteUpdateRequest, ApiError> {
    let p = &req.params;
    let mut patch = RouteUpdateRequest::default();
    match req.op {
        BatchOpKind::ReplaceTarget => {
            patch.targets = Some(p.targets.clone().unwrap_or_default());
        }
        BatchOpKind::SwitchIngress => {
            // Single source for the pinned-only case: the handler
            // resolves the derived group once (same membership query
            // and order as validate::resolve_ingress) and it is set
            // explicitly here, matching in-txn prepare validation.
            patch.ingress_group_id = p.ingress_group_id.or(derived_group);
            patch.pinned_ingress_node_id = Some(p.pinned_ingress_node_id);
        }
        BatchOpKind::SwitchEgress => {
            let egress =
                destination.ok_or_else(|| validation("params.egress_node_id", "required"))?;
            let mut new_hops = input.hops.clone();
            let last = new_hops
                .last_mut()
                .ok_or_else(|| switch_error("egress_direct", "direct route has no egress hop"))?;
            egress.assign(input, last, p.egress_endpoint.as_deref())?;
            patch.hops = Some(new_hops);
        }
        BatchOpKind::SetTags => {
            patch.tags = Some(p.tags.clone().unwrap_or_default());
        }
        BatchOpKind::SetSortOrder => {
            patch.sort_order = Some(
                *sort_map
                    .get(&route_id)
                    .ok_or_else(|| validation("params.sort_orders", "missing sort_order"))?,
            );
        }
        BatchOpKind::SetRateLimit => {
            patch.bandwidth_up_bps = p.bandwidth_up_bps;
            patch.bandwidth_down_bps = p.bandwidth_down_bps;
        }
        BatchOpKind::Suspend | BatchOpKind::Resume => {}
    }
    Ok(patch)
}

/// A preview must apply exactly the same transformation as the write.
pub(super) fn edit_input(
    req: &BatchOpsRequest,
    input: &mut RouteInput,
    route_id: Uuid,
    sort_map: &HashMap<Uuid, i32>,
    derived_group: Option<Uuid>,
    destination: Option<&Egress>,
) -> Result<(), ApiError> {
    let patch = build_patch(req, input, route_id, sort_map, derived_group, destination)?;
    apply_patch(input, &patch);
    // Both reverse switches dial the pinned ingress. Let reverse::bind
    // derive its registered listener and identity under the placement locks.
    if input.direction == TunnelDirection::Reverse
        && matches!(
            req.op,
            BatchOpKind::SwitchIngress | BatchOpKind::SwitchEgress
        )
        && let [hop] = input.hops.as_mut_slice()
    {
        hop.endpoint.clear();
        hop.server_name.clear();
    }
    Ok(())
}

/// One item inside the caller's transaction. `Ok(None)` = lifecycle
/// no-op (already in desired state).
async fn apply_in_txn(
    service: &RouteService,
    txn: &sea_orm::DatabaseTransaction,
    req: &BatchOpsRequest,
    route_id: Uuid,
    sort_map: &HashMap<Uuid, i32>,
    derived_group: Option<Uuid>,
    destination: Option<&Egress>,
) -> Result<Option<route::Model>, ApiError> {
    let transition = match req.op {
        BatchOpKind::Suspend => Some(Transition::Suspend),
        BatchOpKind::Resume => Some(Transition::Resume),
        _ => None,
    };
    if let Some(action) = transition {
        return Ok(service
            .transition_in_txn(txn, route_id, action)
            .await?
            .into_changed_model());
    }
    service
        .edit_in_txn(
            txn,
            route_id,
            req.expected_revisions.get(&route_id).map(String::as_str),
            false,
            async |_, _| Ok(()),
            |input| edit_input(req, input, route_id, sort_map, derived_group, destination),
        )
        .await
        .map(Some)
}

/// Atomic apply: all items in one `BEGIN IMMEDIATE` transaction;
/// any failure rolls back everything (transaction dropped
/// uncommitted), with no events, cache syncs, or version bumps.
pub(super) async fn apply_atomic(
    state: &AppState,
    req: &BatchOpsRequest,
    route_ids: &[Uuid],
    sort_map: &HashMap<Uuid, i32>,
    derived_group: Option<Uuid>,
    actor_id: Uuid,
) -> Result<(), ApiError> {
    let service = RouteService::from_state(state);
    let txn = begin_immediate(&state.db).await?;
    let destination = Egress::load(&txn, req, state.assigned_streams).await?;
    let mut changed: Vec<route::Model> = Vec::new();
    for route_id in route_ids {
        if let Some(model) = apply_in_txn(
            &service,
            &txn,
            req,
            *route_id,
            sort_map,
            derived_group,
            destination.as_ref(),
        )
        .await?
        {
            changed.push(model);
        }
    }
    txn.commit().await.map_err(map_db)?;
    finish_committed(state, &changed, action_name(req.op), actor_id).await;
    Ok(())
}
