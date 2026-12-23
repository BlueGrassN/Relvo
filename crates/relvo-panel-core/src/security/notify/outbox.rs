//! Persist only the closed operator-alert projection, not arbitrary bus
//! payloads or destination credentials. The primary key makes stage/publish
//! idempotent. A slow receiver cannot evict committed pending notifications.
use sea_orm::entity::prelude::*;
use sea_orm::{
    DatabaseTransaction, QueryOrder, Set,
    sea_query::{Expr, OnConflict},
};
use serde::{Deserialize, Serialize};

use super::{AlertEvent, alert_event_from_panel};
use crate::error::ApiError;
use crate::traits::PanelEvent;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "alert_outbox")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub body: String,
    pub queued_at: i64,
    pub retry_at: i64,
    pub attempts: i32,
    pub delivered: i32,
    pub completed_at: Option<i64>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}
impl ActiveModelBehavior for ActiveModel {}

pub const TELEGRAM: i32 = 1;
pub const WEBHOOK: i32 = 2;
pub const SMTP: i32 = 4;
const MAX_PENDING: u64 = 100_000;

/// Preserve only fields required by quota-crossing suppression.
#[derive(Serialize, Deserialize)]
pub struct Stored {
    pub alert: Option<AlertEvent>,
    pub quota: Option<PanelEvent>,
}

fn quota_event(event: &PanelEvent) -> Option<PanelEvent> {
    if !matches!(
        event.event_type.as_str(),
        "node_quota_alert" | "node_quota_no_new" | "node_quota_fused" | "node_quota_restored"
    ) {
        return None;
    }
    let node_id = serde_json::from_value::<Uuid>(event.payload.get("node_id")?.clone()).ok()?;
    let payload = if event.event_type == "node_quota_restored" {
        serde_json::json!({"node_id": node_id})
    } else {
        let period_end_unix = event.payload.get("period_end_unix")?.as_i64()?;
        let action = serde_json::from_value::<crate::dto::OverLimitAction>(
            event.payload.get("action")?.clone(),
        )
        .ok()?;
        let limit = event.payload.get("monthly_traffic_limit_bytes")?.as_u64()?;
        serde_json::json!({
            "node_id": node_id,
            "period_end_unix": period_end_unix,
            "action": action,
            "monthly_traffic_limit_bytes": limit,
        })
    };
    Some(PanelEvent {
        event_id: event.event_id,
        event_type: event.event_type.clone(),
        actor_id: None,
        payload,
        occurred_at_unix: event.occurred_at_unix,
    })
}

fn project(event: &PanelEvent) -> Option<Stored> {
    let alert = alert_event_from_panel(event);
    let quota = quota_event(event);
    if alert.is_none() && quota.is_none() {
        return None;
    }
    Some(Stored { alert, quota })
}

/// Transactional commit for state transitions; publish-only producers also
/// use this at their boundary. Backpressure is an explicit error.
pub async fn enqueue(db: &impl ConnectionTrait, event: &PanelEvent) -> Result<(), ApiError> {
    let Some(stored) = project(event) else {
        return Ok(());
    };
    if Entity::find_by_id(event.event_id).one(db).await?.is_some() {
        return Ok(());
    }
    if Entity::find()
        .filter(Column::CompletedAt.is_null())
        .count(db)
        .await?
        >= MAX_PENDING
    {
        return Err(ApiError::internal(
            "operator alert outbox capacity exhausted",
        ));
    }
    let now = chrono::Utc::now();
    Entity::insert(ActiveModel {
        id: Set(event.event_id),
        body: Set(serde_json::to_string(&stored)
            .map_err(|_| ApiError::internal("operator alert encoding failed"))?),
        queued_at: Set(now.timestamp_micros()),
        retry_at: Set(now.timestamp()),
        attempts: Set(0),
        delivered: Set(0),
        completed_at: Set(None),
    })
    .on_conflict(OnConflict::column(Column::Id).do_nothing().to_owned())
    .exec_without_returning(db)
    .await?;
    Ok(())
}

/// Read one due row at a time: network delivery never holds a DB transaction
/// or an in-memory backlog. The deployment has one panel dispatch worker.
pub async fn next(db: &impl ConnectionTrait, now: i64) -> Result<Option<Model>, DbErr> {
    Entity::find()
        .filter(Column::CompletedAt.is_null())
        .filter(Column::RetryAt.lte(now))
        .order_by_asc(Column::RetryAt)
        .order_by_asc(Column::QueuedAt)
        .one(db)
        .await
}

pub async fn mark(db: &impl ConnectionTrait, id: Uuid, delivered: i32) -> Result<(), DbErr> {
    Entity::update_many()
        .col_expr(Column::Delivered, Expr::val(delivered))
        .filter(Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

pub async fn complete(db: &impl ConnectionTrait, id: Uuid, now: i64) -> Result<(), DbErr> {
    Entity::update_many()
        .col_expr(Column::CompletedAt, Expr::val(now))
        .filter(Column::Id.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

pub async fn retry(db: &impl ConnectionTrait, row: &Model, now: i64) -> Result<(), DbErr> {
    let attempts = row.attempts.saturating_add(1);
    let delay = (5_i64 << u32::try_from(attempts.clamp(0, 7)).unwrap_or(7)).min(600);
    Entity::update_many()
        .col_expr(Column::RetryAt, Expr::val(now.saturating_add(delay)))
        .col_expr(Column::Attempts, Expr::val(attempts))
        .filter(Column::Id.eq(row.id))
        .exec(db)
        .await?;
    Ok(())
}

/// Keep short-lived tombstones to cover stage/commit/dispatch/publish races.
pub async fn prune(db: &impl ConnectionTrait, now: i64) -> Result<(), DbErr> {
    Entity::delete_many()
        .filter(Column::CompletedAt.lt(now.saturating_sub(300)))
        .exec(db)
        .await?;
    Ok(())
}

/// Decorate the embedding's event bus without changing its SSE contract.
pub struct JournalBus {
    db: DatabaseConnection,
    inner: std::sync::Arc<dyn crate::traits::EventBus>,
}
impl JournalBus {
    pub fn new(db: DatabaseConnection, inner: std::sync::Arc<dyn crate::traits::EventBus>) -> Self {
        Self { db, inner }
    }
}

#[async_trait::async_trait]
impl crate::traits::EventBus for JournalBus {
    async fn stage(&self, tx: &DatabaseTransaction, event: &PanelEvent) -> Result<(), ApiError> {
        enqueue(tx, event).await?;
        self.inner.stage(tx, event).await
    }

    async fn due_notices(
        &self,
        tx: &DatabaseTransaction,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<PanelEvent>, ApiError> {
        let notices = self.inner.due_notices(tx, at).await?;
        for event in &notices {
            enqueue(tx, event).await?;
        }
        Ok(notices)
    }

    async fn operation(
        &self,
        operation: &crate::security::audit::operation::Operation,
        status: u16,
    ) -> Result<(), ApiError> {
        self.inner.operation(operation, status).await
    }

    async fn stage_route(
        &self,
        tx: &DatabaseTransaction,
        before: Option<&crate::entity::route::Model>,
        model: &crate::entity::route::Model,
        action: &str,
    ) -> Result<(), ApiError> {
        self.inner.stage_route(tx, before, model, action).await
    }

    async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
        let durable = enqueue(&self.db, &event).await;
        let visible = self.inner.publish(event).await;
        durable?;
        visible
    }

    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<PanelEvent> {
        self.inner.subscribe()
    }
}
