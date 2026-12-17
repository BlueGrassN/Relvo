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
    pub(super) async fn activation_allowed(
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
        let model = locked_route(txn, id).await?;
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
                "renew the subscription before resuming the route",
            ));
        }
        let expired = model.expires_at.is_some_and(|exp| exp <= now);
        let current = model.lifecycle_state;
        let desired = match action {
            Transition::Suspend => Lifecycle::Suspended,
            Transition::Expire | Transition::Renew { .. }
                if matches!(current, Lifecycle::Suspended | Lifecycle::SuspendedPro) =>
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
                )
                .await?
            }
            Transition::Delete => return Err(ApiError::internal("invalid route transition")),
        };
        if desired == Lifecycle::Active && (current != desired || action == Transition::Resume) {
            direct::check_activation(txn, &model, &self.capabilities).await?;
        }
        if current == desired {
            return Ok(RouteChange {
                model,
                action: None,
            });
        }
        let affected = helpers::affected_nodes(txn, &input_from_model(&model)?).await?;
        let mut active: route::ActiveModel = model.into();
        active.lifecycle_state = Set(desired);
        let updated = active.update(txn).await.map_err(map_db)?;
        helpers::bump_nodes(txn, &affected).await?;
        Ok(RouteChange {
            model: updated,
            action: Some(action),
        })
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
            None => {}
        }
    }
}
