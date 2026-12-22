//! Stage route operations in the caller's transaction, then publish on commit.
use super::{
    Lifecycle, RouteService, begin_immediate, helpers, input_from_model, locked_route, map_db,
    to_response, traffic_state, validation,
};
use crate::{
    dto::route::{
        RouteCreateRequest, RouteExtendRequest, RouteResponse, RouteUpdateRequest,
        TrafficAdjustRequest,
    },
    entity::route,
    error::ApiError,
    services::route::{direct, peer},
};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use sea_orm::{ActiveModelTrait, DatabaseTransaction, Set};
use std::collections::BTreeSet;
use uuid::Uuid;

/// An updated route whose transaction is still owned by the caller.
pub struct PendingOperation {
    model: route::Model,
    action: &'static str,
}

impl PendingOperation {
    pub(super) fn matches_created(&self, model: &route::Model) -> bool {
        self.action == "created" && self.model == *model
    }

    #[must_use]
    pub fn model(&self) -> &route::Model {
        &self.model
    }
}

impl RouteService {
    /// Stage an ordinary creation. Call `publish_operation` only after commit.
    pub async fn create_in(
        &self,
        txn: &DatabaseTransaction,
        req: &RouteCreateRequest,
    ) -> Result<PendingOperation, ApiError> {
        let input = self.prepare_create(txn, req).await?;
        let model = helpers::create_one(txn, &input).await?;
        self.stage_change(txn, None, &model, "created").await?;
        Ok(PendingOperation {
            model,
            action: "created",
        })
    }

    /// Apply a validated patch inside an existing transaction.
    pub async fn update_in(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        req: &RouteUpdateRequest,
    ) -> Result<PendingOperation, ApiError> {
        let model = self
            .edit_in_txn(
                txn,
                id,
                req.expected_config_revision.as_deref(),
                req.traffic_limit_bytes.is_some(),
                async |_, _| Ok(()),
                |input| {
                    super::apply_patch(input, req);
                    Ok(())
                },
            )
            .await?;
        Ok(PendingOperation {
            model,
            action: "updated",
        })
    }

    /// Redact input-only credentials and compute the revision of this exact row.
    pub fn response_for(model: &route::Model) -> Result<RouteResponse, ApiError> {
        to_response(model)
    }

    /// Acquire all route locks in UUID order before checking workspace access.
    /// Operations can then run in the user's order, including repeated IDs.
    pub async fn begin_operations(
        &self,
        rule_ids: BTreeSet<Uuid>,
    ) -> Result<(DatabaseTransaction, BTreeSet<Uuid>), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let mut workspaces = BTreeSet::new();
        for id in rule_ids {
            workspaces.insert(locked_route(&txn, id).await?.workspace_id);
        }
        Ok((txn, workspaces))
    }

    /// Publish only after the transaction containing this operation commits.
    pub async fn publish_operation(&self, operation: PendingOperation, actor_id: Option<Uuid>) {
        self.finish(&operation.model, actor_id, operation.action)
            .await;
    }

    async fn commit_operation(
        &self,
        txn: DatabaseTransaction,
        operation: PendingOperation,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        let response = self.display(&operation.model)?;
        txn.commit().await.map_err(map_db)?;
        self.publish_operation(operation, actor_id).await;
        Ok(response)
    }

    pub async fn extend(
        &self,
        id: Uuid,
        req: &RouteExtendRequest,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        match (req.extend_days, req.expires_at) {
            (Some(_), Some(_)) => Err(validation(
                "extend_days",
                "set only one of extend_days/expires_at",
            )),
            (None, None) => Err(validation(
                "extend_days",
                "extend_days or expires_at is required",
            )),
            (Some(days), None) if days <= 0 => Err(validation("extend_days", "must be > 0")),
            (Some(days), None) => {
                self.extend_seconds(id, i64::from(days) * 86_400, Utc::now(), actor_id)
                    .await
            }
            (None, Some(exp)) => {
                let txn = begin_immediate(&self.db).await?;
                let operation = self.extend_locked(&txn, id, true, |_, _| Ok(exp)).await?;
                self.commit_operation(txn, operation, actor_id).await
            }
        }
    }

    pub async fn extend_seconds(
        &self,
        id: Uuid,
        seconds: i64,
        requested_at: DateTime<Utc>,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let operation = self
            .extend_seconds_in(&txn, id, seconds, requested_at)
            .await?;
        self.commit_operation(txn, operation, actor_id).await
    }

    /// Compute the relative deadline from the locked row, including earlier
    /// operations in the same batch. A delayed operation starts at lock time.
    pub async fn extend_seconds_in(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        seconds: i64,
        requested_at: DateTime<Utc>,
    ) -> Result<PendingOperation, ApiError> {
        if seconds <= 0 {
            return Err(validation("seconds", "must be > 0"));
        }
        self.extend_locked(txn, id, true, |old, now| {
            let base = old.unwrap_or(now).max(now).max(requested_at);
            Duration::try_seconds(seconds)
                .and_then(|duration| base.checked_add_signed(duration))
                .ok_or_else(|| validation("expires_at", "expiry overflow"))
        })
        .await
    }

    /// Validate and apply a new absolute or relative deadline inside a transaction.
    pub async fn extend_in(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        req: &RouteExtendRequest,
        auto_resume: bool,
    ) -> Result<PendingOperation, ApiError> {
        self.extend_locked(txn, id, auto_resume, |old, now| {
            match (req.extend_days, req.expires_at) {
                (Some(days), None) if days > 0 => Duration::try_days(i64::from(days))
                    .and_then(|delta| old.unwrap_or(now).max(now).checked_add_signed(delta))
                    .ok_or_else(|| validation("expires_at", "expiry overflow")),
                (None, Some(deadline)) => Ok(deadline),
                _ => Err(validation(
                    "extend_days",
                    "set positive extend_days or expires_at",
                )),
            }
        })
        .await
    }

    async fn extend_locked(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        auto_resume: bool,
        deadline: impl FnOnce(Option<DateTime<Utc>>, DateTime<Utc>) -> Result<DateTime<Utc>, ApiError>,
    ) -> Result<PendingOperation, ApiError> {
        let model = locked_route(txn, id).await?;
        peer::ordinary(&model)?;
        let now = Utc::now();
        let new_expiry = deadline(model.expires_at, now)?.trunc_subsecs(6);
        if new_expiry <= now {
            return Err(validation("expires_at", "must be in the future"));
        }
        // Extending a route changes its own deadline only. Check the
        // independent activation policy even before the next expiry scan.
        let current = model.lifecycle_state;
        let next = if matches!(
            current,
            Lifecycle::Active | Lifecycle::QuotaExceeded | Lifecycle::ExpiredSuspended
        ) && !self.activation_allowed(txn, id, now).await?
        {
            Lifecycle::ExpiredSuspended
        } else if auto_resume && current == Lifecycle::ExpiredSuspended {
            Lifecycle::Active
        } else {
            current
        };
        let new_state = traffic_state(
            txn,
            next,
            model.workspace_id,
            model.traffic_used_bytes,
            model.traffic_limit_bytes,
            Some(new_expiry),
            self.capabilities.flow.as_deref().map(|flow| (id, flow)),
        )
        .await?;
        if new_state == Lifecycle::Active && model.lifecycle_state != new_state {
            direct::check_activation(txn, &model, &self.capabilities).await?;
        }
        let input = input_from_model(&model)?;
        let affected = helpers::affected_nodes(txn, &input).await?;
        let mut active: route::ActiveModel = model.clone().into();
        active.expires_at = Set(Some(new_expiry));
        active.lifecycle_state = Set(new_state);
        let updated = active.update(txn).await.map_err(map_db)?;
        helpers::bump_nodes(txn, &affected).await?;
        self.stage_change(txn, Some(&model), &updated, "extended")
            .await?;
        Ok(PendingOperation {
            model: updated,
            action: "extended",
        })
    }

    pub async fn adjust_traffic(
        &self,
        id: Uuid,
        req: &TrafficAdjustRequest,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        self.adjust_traffic_if(id, req, None, actor_id).await
    }

    /// Compare the optional precondition and update the counter while
    /// holding the same lock as ingestion and period resets.
    pub async fn adjust_traffic_if(
        &self,
        id: Uuid,
        req: &TrafficAdjustRequest,
        expected_used: Option<i64>,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let operation = self.adjust_traffic_in(&txn, id, req, expected_used).await?;
        self.commit_operation(txn, operation, actor_id).await
    }

    pub async fn adjust_traffic_in(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        req: &TrafficAdjustRequest,
        expected_used: Option<i64>,
    ) -> Result<PendingOperation, ApiError> {
        if req.delta_bytes.is_none() && req.reset_used != Some(true) {
            return Err(validation(
                "delta_bytes",
                "delta_bytes or reset_used is required",
            ));
        }
        let model = locked_route(txn, id).await?;
        peer::ordinary(&model)?;
        if expected_used.is_some_and(|expected| expected != model.traffic_used_bytes) {
            return Err(crate::services::quota::conflict(
                "stale traffic expectation",
            ));
        }
        let base = if req.reset_used == Some(true) {
            0
        } else {
            model.traffic_used_bytes
        };
        let new_used = base
            .checked_add(req.delta_bytes.unwrap_or(0))
            .ok_or_else(|| validation("delta_bytes", "overflow"))?;
        if new_used < 0 {
            return Err(validation(
                "delta_bytes",
                "traffic_used_bytes would become negative",
            ));
        }
        let input = input_from_model(&model)?;
        let affected = helpers::affected_nodes(txn, &input).await?;
        let state = self
            .edited_state(
                txn,
                &model,
                new_used,
                model.traffic_limit_bytes,
                model.expires_at,
            )
            .await?;
        let mut active: route::ActiveModel = model.clone().into();
        active.lifecycle_state = Set(state);
        active.traffic_used_bytes = Set(new_used);
        let updated = active.update(txn).await.map_err(map_db)?;
        helpers::bump_nodes(txn, &affected).await?;
        let action = if req.reset_used == Some(true) {
            "traffic_reset"
        } else {
            "traffic_adjusted"
        };
        self.stage_change(txn, Some(&model), &updated, action)
            .await?;
        Ok(PendingOperation {
            model: updated,
            action,
        })
    }
}
