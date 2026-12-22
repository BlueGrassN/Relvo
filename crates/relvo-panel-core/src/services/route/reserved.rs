//! Binding a reserved socket still runs ordinary route validation. An
//! extension first authenticates its owner and locks its reservation in
//! this same transaction. Only the matching anonymous hold is consumed.
use chrono::Utc;
use sea_orm::{ActiveModelTrait, DatabaseTransaction, Set};
use uuid::Uuid;

use super::{
    RouteService, actions, helpers, input_from_create,
    model::{ExternalReservation, RouteInput},
    ports::{self, ExistingRoute, IngressScope},
    prepare_with_capabilities,
};
use crate::{
    dto::{enums::RouteLifecycleState as Lifecycle, route::RouteCreateRequest},
    entity::route,
    error::ApiError,
    services::quota::conflict,
};

fn changed() -> ApiError {
    conflict("listener reservation missing or changed")
}

pub(super) fn consume(
    hold: Uuid,
    input: &RouteInput,
    existing: &[ExistingRoute],
) -> Result<Vec<ExistingRoute>, ApiError> {
    let local = input.pinned_ingress_node_id.ok_or_else(changed)?;
    let ip = ports::effective_ip(&input.listen_ip_override);
    let matches = |r: &ExistingRoute| {
        r.id.is_nil()
            && r.hold_id == Some(hold)
            && matches!(r.scope, IngressScope::Pinned(id) if id == local)
            && r.listen_ip == ip
            && r.protocol == input.protocol
            && r.start <= input.listen_port_start
            && input.listen_port_end <= r.end
            && input.listen_port_start <= input.listen_port_end
    };
    if hold.is_nil() || !existing.iter().any(matches) {
        return Err(changed());
    }
    Ok(existing.iter().filter(|r| !matches(r)).cloned().collect())
}

fn owner(model: &route::Model, hold: Uuid) -> Result<Uuid, ApiError> {
    let reservation = model
        .guard_policy_json
        .external_reservation
        .as_ref()
        .filter(|r| {
            !r.released
                && r.hold_id == Some(hold)
                && model.pinned_ingress_node_id == Some(r.reporter)
        })
        .ok_or_else(changed)?;
    Ok(reservation.reporter)
}

impl RouteService {
    /// Write a pinned direct listener in the caller's transaction. Updates
    /// retain counters and cannot change the owner, node or workspace.
    /// Publish the returned row with `publish_assignment` only after commit.
    pub async fn bind_reserved_listener(
        &self,
        tx: &DatabaseTransaction,
        hold: Uuid,
        update: Option<Uuid>,
        request: &RouteCreateRequest,
    ) -> Result<route::Model, ApiError> {
        let mut input = input_from_create(request);
        let local = input.pinned_ingress_node_id.ok_or_else(changed)?;
        if !input.hops.is_empty() || local.is_nil() {
            return Err(changed());
        }
        let (id, used) = if let Some(id) = update {
            let model = actions::locked_route(tx, id).await?;
            if owner(&model, hold)? != local
                || model.workspace_id != input.workspace_id
                || model.lifecycle_state == Lifecycle::SuspendedExtension
                || !self.activation_allowed(tx, id, Utc::now()).await?
            {
                return Err(changed());
            }
            (id, model.traffic_used_bytes)
        } else {
            (Uuid::new_v4(), 0)
        };
        let existing = ports::load_existing(tx).await?;
        let mut caps = self.capabilities.clone();
        caps.reservation = Some(hold);
        prepare_with_capabilities(tx, &mut input, &existing, update, &caps).await?;
        let mut active = helpers::active_from_input(&input, id)?;
        let Set(guard) = &mut active.guard_policy_json else {
            return Err(ApiError::internal("missing listener guard"));
        };
        guard.external_reservation = Some(ExternalReservation {
            reporter: local,
            hold_id: Some(hold),
            released: false,
        });
        active.traffic_used_bytes = Set(used);
        active.lifecycle_state = Set(actions::traffic_state(
            tx,
            Lifecycle::Active,
            input.workspace_id,
            used,
            input.traffic_limit_bytes,
            input.expires_at,
            self.capabilities.flow.as_deref().map(|flow| (id, flow)),
        )
        .await?);
        let row = if update.is_some() {
            active.update(tx).await?
        } else {
            active.insert(tx).await?
        };
        helpers::bump_nodes(tx, &[local]).await?;
        crate::services::billing::meta::ensure_billable(tx, &[id]).await?;
        actions::reset_status_rows(tx, id, &[local]).await?;
        Ok(row)
    }

    /// Keep the original assignment for late traffic records. A released
    /// assignment is terminal and no longer blocks a later listener.
    pub async fn stop_reserved_listener(
        &self,
        tx: &DatabaseTransaction,
        hold: Uuid,
        id: Uuid,
        release: bool,
    ) -> Result<route::Model, ApiError> {
        let row = actions::locked_route(tx, id).await?;
        let local = owner(&row, hold)?;
        let mut guard = row.guard_policy_json.clone();
        guard
            .external_reservation
            .as_mut()
            .ok_or_else(changed)?
            .released = release;
        let mut active: route::ActiveModel = row.into();
        active.guard_policy_json = Set(guard);
        if active.lifecycle_state.as_ref() != &Lifecycle::SuspendedExtension {
            active.lifecycle_state = Set(Lifecycle::Suspended);
        }
        let row = active.update(tx).await?;
        helpers::bump_nodes(tx, &[local]).await?;
        actions::reset_status_rows(tx, id, &[local]).await?;
        Ok(row)
    }
}
