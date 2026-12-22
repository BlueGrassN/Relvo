//! Stage a route change with its caller's business transaction. Only the
//! caller may commit it. Cache and bus side effects follow a successful commit.
use super::{
    Lifecycle, RouteService, helpers, input_from_model, locked_route, map_db, not_found,
    reset_status_rows,
};
use crate::{
    entity::route,
    error::{ApiError, ErrorCode},
    services::route::{direct, peer},
};
use chrono::{DateTime, Utc};
use sea_orm::{ActiveModelTrait, DatabaseTransaction, EntityTrait, Set};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Suspend,
    Resume,
    /// Automated expiry must preserve operator pauses.
    Expire,
    /// Lift only a pause owned by expiry, respecting independent route deadlines.
    Renew {
        was_due: bool,
    },
    /// Change only the effective cap. Preserve existing usage and manual
    /// suspensions. A distinct deadline may still block reactivation.
    ApplyLimit {
        limit: Option<i64>,
        release_expiry: bool,
    },
    Delete,
}

#[must_use]
pub struct RouteChange {
    pub(super) model: route::Model,
    action: Option<Transition>,
}

impl RouteChange {
    pub(crate) fn into_changed_model(self) -> Option<route::Model> {
        self.action.map(|_| self.model)
    }

    #[must_use]
    pub fn lifecycle_state(&self) -> Lifecycle {
        self.model.lifecycle_state
    }

    #[must_use]
    pub fn changed(&self) -> bool {
        self.action.is_some()
    }
}

impl RouteService {
    pub(in crate::services::route) async fn activation_allowed(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, ApiError> {
        match &self.capabilities.activation_gate {
            Some(gate) => {
                use sea_orm::{QueryFilter, QuerySelect};
                Ok(route::Entity::find_by_id(id)
                    .filter(gate.eligible_routes(now))
                    .select_only()
                    .column(route::Column::Id)
                    .into_tuple::<Uuid>()
                    .one(txn)
                    .await
                    .map_err(map_db)?
                    .is_some())
            }
            None => Ok(true),
        }
    }

    pub async fn transition_in_txn(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        action: Transition,
    ) -> Result<RouteChange, ApiError> {
        let mut model = locked_route(txn, id).await?;
        if action == Transition::Delete {
            if !peer::withdrawn(&model) {
                peer::ordinary(&model)?;
            }
            let affected = crate::services::billing::retirement::retire(txn, &model).await?;
            reset_status_rows(txn, id, &[]).await?;
            helpers::bump_nodes(txn, &affected).await?;
            let deleted = route::Entity::delete_by_id(id)
                .exec(txn)
                .await
                .map_err(map_db)?;
            if deleted.rows_affected != 1 {
                return Err(not_found("route", id));
            }
            self.stage_change(txn, Some(&model), &model, "deleted")
                .await?;
            return Ok(RouteChange {
                model,
                action: Some(action),
            });
        }
        peer::ordinary(&model)?;
        let now = Utc::now();
        if action == Transition::Resume && !self.activation_allowed(txn, id, now).await? {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "the route is ineligible for reactivation under the current policy",
            ));
        }
        let current = model.lifecycle_state;
        let original = model.clone();
        let original_limit = model.traffic_limit_bytes;
        let desired = self.target_lifecycle(txn, &mut model, action, now).await?;
        if desired == Lifecycle::Active && (current != desired || action == Transition::Resume) {
            direct::check_activation(txn, &model, &self.capabilities).await?;
        }
        if current == desired && original_limit == model.traffic_limit_bytes {
            return Ok(RouteChange {
                model,
                action: None,
            });
        }
        let affected = helpers::affected_nodes(txn, &input_from_model(&model)?).await?;
        let limit = model.traffic_limit_bytes;
        let mut active: route::ActiveModel = model.into();
        if original_limit != limit {
            active.traffic_limit_bytes = Set(limit);
        }
        active.lifecycle_state = Set(desired);
        let updated = active.update(txn).await.map_err(map_db)?;
        helpers::bump_nodes(txn, &affected).await?;
        let change = match desired {
            _ if current == desired => "updated",
            Lifecycle::Active => "resumed",
            Lifecycle::ExpiredSuspended => "expired",
            _ => "suspended",
        };
        self.stage_change(txn, Some(&original), &updated, change)
            .await?;
        Ok(RouteChange {
            model: updated,
            action: Some(
                if matches!(action, Transition::ApplyLimit { .. }) && current != desired {
                    match desired {
                        Lifecycle::Active => Transition::Resume,
                        Lifecycle::ExpiredSuspended => Transition::Expire,
                        _ => Transition::Suspend,
                    }
                } else {
                    action
                },
            ),
        })
    }

    async fn target_lifecycle(
        &self,
        txn: &DatabaseTransaction,
        model: &mut route::Model,
        action: Transition,
        now: DateTime<Utc>,
    ) -> Result<Lifecycle, ApiError> {
        let id = model.id;
        let expired = model.expires_at.is_some_and(|exp| exp <= now);
        let current = model.lifecycle_state;
        if current == Lifecycle::SuspendedExtension
            && action == Transition::Resume
            && !self
                .capabilities
                .activation_gate
                .as_ref()
                .is_some_and(|gate| gate.allows_extension_resume())
        {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "required route extensions are unavailable",
            ));
        }
        let desired = match action {
            Transition::ApplyLimit {
                limit,
                release_expiry,
            } => {
                if limit.is_some_and(|n| n < 0) {
                    return Err(ApiError::bad_request("invalid traffic limit"));
                }
                model.traffic_limit_bytes = limit;
                let initial = if release_expiry && current == Lifecycle::ExpiredSuspended {
                    Lifecycle::Active
                } else {
                    current
                };
                let desired = super::traffic_state(
                    txn,
                    initial,
                    model.workspace_id,
                    model.traffic_used_bytes,
                    limit,
                    model.expires_at,
                    self.capabilities.flow.as_deref().map(|flow| (id, flow)),
                )
                .await?;
                if desired == Lifecycle::Active
                    && current != desired
                    && !self.activation_allowed(txn, id, now).await?
                {
                    Lifecycle::ExpiredSuspended
                } else {
                    desired
                }
            }
            Transition::Suspend if current == Lifecycle::SuspendedExtension => current,
            Transition::Suspend => Lifecycle::Suspended,
            Transition::Expire | Transition::Renew { .. }
                if matches!(
                    current,
                    Lifecycle::Suspended | Lifecycle::SuspendedExtension
                ) =>
            {
                current
            }
            Transition::Expire => Lifecycle::ExpiredSuspended,
            Transition::Renew { .. } | Transition::Resume if expired => Lifecycle::ExpiredSuspended,
            Transition::Renew { was_due } if !was_due || current != Lifecycle::ExpiredSuspended => {
                current
            }
            // Explicit resume must report the reason activation is denied.
            Transition::Resume => Lifecycle::Active,
            Transition::Renew { .. } => {
                super::traffic_state(
                    txn,
                    Lifecycle::Active,
                    model.workspace_id,
                    model.traffic_used_bytes,
                    model.traffic_limit_bytes,
                    model.expires_at,
                    self.capabilities.flow.as_deref().map(|flow| (id, flow)),
                )
                .await?
            }
            Transition::Delete => return Err(ApiError::internal("invalid route transition")),
        };
        Ok(desired)
    }

    pub async fn publish_transition(&self, change: RouteChange, actor_id: Option<Uuid>) {
        let model = change.model;
        match change.action {
            Some(Transition::Delete) => {
                self.finish_delete(model.id, model.workspace_id, actor_id)
                    .await;
            }
            Some(Transition::Suspend | Transition::Expire) => {
                self.finish(&model, actor_id, "suspended").await;
            }
            Some(Transition::Resume | Transition::Renew { .. }) => {
                self.finish(&model, actor_id, "resumed").await;
            }
            Some(Transition::ApplyLimit { .. }) => {
                self.finish(&model, actor_id, "updated").await;
            }
            None => {}
        }
    }
}
