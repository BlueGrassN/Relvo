//! Route update/delete, lifecycle + traffic actions and
//! node-status reads (split from `route.rs` for size). Every mutation
//! runs in one transaction and finishes with the parent module's
//! post-commit publish/cache step.

mod operations;
pub use operations::PendingOperation;
pub mod port;
mod status;
mod transition;
pub(crate) use status::{retain_status_rows, sync_direct};
pub use transition::{RouteChange, Transition};

use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

use super::RouteService;
use super::helpers;
use super::patch::apply_patch;
use super::validate::{Source, prepare_listener};
use super::view::{input_from_model, to_response};
use crate::dto::enums::RouteLifecycleState as Lifecycle;
use crate::dto::route::{RouteNodeStatusResponse, RouteResponse, RouteUpdateRequest};
use crate::entity::{route, route_node_status};
use crate::error::ApiError;
use crate::services::quota::model::parse_enum;
use crate::services::quota::{begin_immediate, map_db, not_found, validation};

pub(super) struct PreparedEdit {
    pub(super) model: route::Model,
    pub(super) input: super::model::RouteInput,
    old_cycle: crate::dto::enums::ResetCycle,
    // Current recipients always precede nodes that only need a withdrawal.
    current_count: usize,
    pub(super) affected: Vec<Uuid>,
}

pub(super) async fn locked_route(
    txn: &DatabaseTransaction,
    id: Uuid,
) -> Result<route::Model, ApiError> {
    let mut query = route::Entity::find_by_id(id);
    if txn.get_database_backend() == DbBackend::Postgres {
        query = query.lock_exclusive();
    }
    query
        .one(txn)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("route", id))
}

/// Only traffic-owned suspensions can be lifted by a counter or cap edit.
pub(super) async fn traffic_state(
    txn: &DatabaseTransaction,
    state: Lifecycle,
    workspace_id: Uuid,
    used: i64,
    limit: Option<i64>,
    expires: Option<chrono::DateTime<Utc>>,
    flow: Option<(Uuid, &dyn crate::hub::flow::FlowCoordinator)>,
) -> Result<Lifecycle, ApiError> {
    use crate::services::quota::cutoff;
    if !matches!(state, Lifecycle::Active | Lifecycle::QuotaExceeded) {
        return Ok(state);
    }
    let now = Utc::now();
    if expires.is_some_and(|t| t <= now) {
        return Ok(Lifecycle::ExpiredSuspended);
    }
    let rule_exhausted = limit.is_some_and(|cap| used >= cap);
    if rule_exhausted && flow.is_none() {
        return Ok(Lifecycle::QuotaExceeded);
    }
    let workspace_exhausted = cutoff::load(txn, [workspace_id].into(), now)
        .await
        .map_err(map_db)?
        .get(&workspace_id)
        .is_some_and(|ws| !ws.has_capacity);
    if workspace_exhausted || rule_exhausted {
        if let Some((id, flow)) = flow
            && flow
                .continue_after_quota(txn, workspace_id, id, workspace_exhausted, rule_exhausted)
                .await?
        {
            return Ok(Lifecycle::Active);
        }
        return Ok(Lifecycle::QuotaExceeded);
    }
    Ok(Lifecycle::Active)
}

pub(super) async fn reset_status_rows(
    txn: &sea_orm::DatabaseTransaction,
    route_id: Uuid,
    node_ids: &[Uuid],
) -> Result<(), ApiError> {
    let rows = route_node_status::Entity::find()
        .filter(route_node_status::Column::RouteId.eq(route_id))
        .all(txn)
        .await
        .map_err(map_db)?;
    for row in rows {
        route_node_status::Entity::delete_by_id((row.route_id, row.node_id))
            .exec(txn)
            .await
            .map_err(map_db)?;
    }
    helpers::insert_status_rows(txn, route_id, node_ids).await
}

impl RouteService {
    /// An edit may raise a cap or lower usage after an independent
    /// deadline but before the separate expiry scan runs.
    async fn edited_state(
        &self,
        txn: &DatabaseTransaction,
        model: &route::Model,
        used: i64,
        limit: Option<i64>,
        expires: Option<chrono::DateTime<Utc>>,
    ) -> Result<Lifecycle, ApiError> {
        let next = traffic_state(
            txn,
            model.lifecycle_state,
            model.workspace_id,
            used,
            limit,
            expires,
            self.capabilities
                .flow
                .as_deref()
                .map(|flow| (model.id, flow)),
        )
        .await?;
        if next == Lifecycle::Active && !self.activation_allowed(txn, model.id, Utc::now()).await? {
            return Ok(Lifecycle::ExpiredSuspended);
        }
        Ok(next)
    }

    pub async fn update(
        &self,
        id: Uuid,
        req: &RouteUpdateRequest,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        self.update_guarded(id, req, actor_id, async |_, _| Ok(()))
            .await
            .and_then(|updated| self.display(&updated))
    }

    /// Evaluate an additional precondition on the locked row inside the
    /// ordinary update transaction. A failed check leaves versions, billing
    /// and notifications untouched. The returned row is the committed value,
    /// for callers that must detect a later intervening manual edit.
    /// The row can include secrets and must never be logged or returned by HTTP.
    pub async fn update_guarded(
        &self,
        id: Uuid,
        req: &RouteUpdateRequest,
        actor_id: Option<Uuid>,
        check: impl AsyncFnOnce(&DatabaseTransaction, &route::Model) -> Result<(), ApiError>,
    ) -> Result<route::Model, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let updated = self
            .edit_in_txn(
                &txn,
                id,
                req.expected_config_revision.as_deref(),
                req.traffic_limit_bytes.is_some(),
                check,
                |input| {
                    apply_patch(input, req);
                    Ok(())
                },
            )
            .await?;
        txn.commit().await.map_err(map_db)?;
        self.finish(&updated, actor_id, "updated").await;
        Ok(updated)
    }

    /// Apply a single edit without publishing. The caller owns commit and
    /// notification, including when multiple edits share a transaction.
    pub(crate) async fn edit_in_txn(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        expected_revision: Option<&str>,
        edit_limit: bool,
        check: impl AsyncFnOnce(&DatabaseTransaction, &route::Model) -> Result<(), ApiError>,
        edit: impl FnOnce(&mut super::model::RouteInput) -> Result<(), ApiError>,
    ) -> Result<route::Model, ApiError> {
        let PreparedEdit {
            model,
            mut input,
            old_cycle,
            current_count,
            affected,
        } = self
            .prepare_edit(txn, id, expected_revision, check, edit)
            .await?;
        if (edit_limit || input.traffic_limit_bytes != model.traffic_limit_bytes)
            && let Some(gate) = &self.capabilities.activation_gate
        {
            input.traffic_limit_bytes = gate
                .edit_traffic_limit(txn, id, input.traffic_limit_bytes)
                .await?;
        }
        let mut active = helpers::active_from_input(&input, id)?;
        active.lifecycle_state = Set(self
            .edited_state(
                txn,
                &model,
                model.traffic_used_bytes,
                input.traffic_limit_bytes,
                input.expires_at,
            )
            .await?);
        active.traffic_used_bytes = Set(model.traffic_used_bytes);
        // Cycle unchanged: preserve the stored anchor. Cycle changed
        // (incl. -> none): `active_from_input` already stamped the
        // fresh `initial_reset_at` (or cleared it for none).
        if input.traffic_reset_cycle == old_cycle {
            active.traffic_reset_at = Set(model.traffic_reset_at);
        }
        let updated = active.update(txn).await.map_err(map_db)?;
        let at = Utc::now();
        crate::services::billing::retirement::record_replacements(txn, &model, &updated, at)
            .await?;
        helpers::bump_nodes(txn, &affected).await?;
        if updated.hops_json != model.hops_json
            || updated.ingress_group_id != model.ingress_group_id
            || updated.external_ref != model.external_ref
            || updated.multiplier_override_bps != model.multiplier_override_bps
        {
            crate::services::billing::meta::ensure_billable_at(txn, &[id], at).await?;
        }
        retain_status_rows(txn, id, &affected[..current_count]).await?;
        self.stage_change(txn, Some(&model), &updated, "updated")
            .await?;
        Ok(updated)
    }

    pub(super) async fn prepare_edit(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        expected_revision: Option<&str>,
        check: impl AsyncFnOnce(&DatabaseTransaction, &route::Model) -> Result<(), ApiError>,
        edit: impl FnOnce(&mut super::model::RouteInput) -> Result<(), ApiError>,
    ) -> Result<PreparedEdit, ApiError> {
        let model = locked_route(txn, id).await?;
        if let Some(expected) = expected_revision
            && (expected.is_empty() || expected != to_response(&model)?.config_revision)
        {
            return Err(crate::services::quota::with_params(
                crate::error::ErrorCode::Conflict,
                "route configuration changed",
                [("reason_code".into(), "stale_route".into())],
            ));
        }
        super::peer::ordinary(&model)?;
        check(txn, &model).await?;
        let mut input = input_from_model(&model)?;
        self.capabilities.require_available(&model, &input)?;
        crate::services::billing::retirement::lock_ingress(txn, &model).await?;
        let old_cycle = input.traffic_reset_cycle;
        let old_affected = helpers::affected_nodes(txn, &input).await?;
        edit(&mut input)?;
        prepare_listener(
            txn,
            &mut input,
            Source::Current,
            Some(id),
            &self.capabilities,
        )
        .await?;
        let mut affected = helpers::affected_nodes(txn, &input).await?;
        let current_count = affected.len();
        for node_id in old_affected {
            if !affected.contains(&node_id) {
                affected.push(node_id);
            }
        }
        Ok(PreparedEdit {
            model,
            input,
            old_cycle,
            current_count,
            affected,
        })
    }

    pub async fn delete(&self, id: Uuid, actor_id: Option<Uuid>) -> Result<(), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let change = self.transition_in_txn(&txn, id, Transition::Delete).await?;
        txn.commit().await.map_err(map_db)?;
        self.publish_transition(change, actor_id).await;
        Ok(())
    }

    async fn set_lifecycle(
        &self,
        id: Uuid,
        suspend: bool,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let action = if suspend {
            Transition::Suspend
        } else {
            Transition::Resume
        };
        let change = self.transition_in_txn(&txn, id, action).await?;
        let response = self.display(&change.model)?;
        txn.commit().await.map_err(map_db)?;
        self.publish_transition(change, actor_id).await;
        Ok(response)
    }

    pub async fn suspend(
        &self,
        id: Uuid,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        self.set_lifecycle(id, true, actor_id).await
    }

    pub async fn resume(
        &self,
        id: Uuid,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        self.set_lifecycle(id, false, actor_id).await
    }

    pub async fn node_status(
        &self,
        route_id: Uuid,
    ) -> Result<Vec<RouteNodeStatusResponse>, ApiError> {
        use crate::entity::node;
        let model = route::Entity::find_by_id(route_id)
            .one(&self.db)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("route", route_id))?;

        let rows = route_node_status::current()
            .filter(route_node_status::Column::RouteId.eq(route_id))
            .filter(route_node_status::Column::State.ne(route_node_status::WITHDRAWN))
            .order_by_asc(route_node_status::Column::NodeId)
            .all(&self.db)
            .await
            .map_err(map_db)?;
        let revision = to_response(&model)?.config_revision;
        let versions: std::collections::HashMap<Uuid, i64> = node::Entity::find()
            .select_only()
            .columns([node::Column::Id, node::Column::ConfigVersion])
            .filter(node::Column::Id.is_in(rows.iter().map(|row| row.node_id)))
            .into_tuple::<(Uuid, i64)>()
            .all(&self.db)
            .await
            .map_err(map_db)?
            .into_iter()
            .collect();
        rows.into_iter()
            .map(|mut row| {
                let desired = versions
                    .get(&row.node_id)
                    .copied()
                    .ok_or_else(|| not_found("node", row.node_id))?;
                if row.reported_version != desired {
                    "pending".clone_into(&mut row.state);
                    row.last_error.clear();
                    row.actual_listen_port = None;
                }
                Ok(RouteNodeStatusResponse {
                    desired_version: u64::try_from(desired).unwrap_or_default(),
                    reported_version: u64::try_from(row.reported_version).unwrap_or_default(),
                    config_revision: revision.clone(),
                    route_id: row.route_id,
                    node_id: row.node_id,
                    state: parse_enum(&row.state, "sync state", row.route_id)?,
                    last_error: if row.last_error.is_empty() {
                        None
                    } else {
                        Some(row.last_error)
                    },
                    applied_version: u64::try_from(row.applied_version).unwrap_or(0),
                    updated_at: row.updated_at,
                    actual_listen_port: row.actual_listen_port.and_then(|p| u32::try_from(p).ok()),
                })
            })
            .collect()
    }
}
