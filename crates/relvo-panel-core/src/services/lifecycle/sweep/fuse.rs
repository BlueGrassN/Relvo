//! One decision for billing, periodic sweeps and administrative changes.
//! The caller holds the node transaction and publishes only after commit.
use chrono::{DateTime, Utc};
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};

use super::panel_event;
use crate::dto::enums::OverLimitAction;
use crate::entity::{node, node_traffic_rollup};
use crate::error::{ApiError, ErrorCode};
use crate::services::node::validate::over_limit_action_from_str;
use crate::services::rate_calculator::parse_billing_timezone;
use crate::services::rollup::buckets::billing_period_bounds;
use crate::traits::PanelEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeFuseOutcome {
    Unchanged,
    AlertOnly,
    Fused,
    Restored,
}

fn validation(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::ValidationFailed, message)
}

fn node_period(
    row: &node::Model,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let tz = parse_billing_timezone(&row.billing_timezone)
        .map_err(|err| validation(format!("node {}: {err}", row.id)))?;
    billing_period_bounds(tz, row.billing_reset_day, now)
}

/// Counted bytes in the node's current period, via its day rollups
/// (bucket starts are local midnights in UTC, period bounds likewise).
pub async fn period_counted_bytes<C: ConnectionTrait>(
    db: &C,
    node_row: &node::Model,
    now: DateTime<Utc>,
) -> Result<i128, ApiError> {
    let (start, end) = node_period(node_row, now)?;
    let rows = node_traffic_rollup::Entity::find()
        .filter(node_traffic_rollup::Column::NodeId.eq(node_row.id))
        .filter(node_traffic_rollup::Column::BucketType.eq("day"))
        .filter(node_traffic_rollup::Column::BucketStart.gte(start))
        .filter(node_traffic_rollup::Column::BucketStart.lt(end))
        .all(db)
        .await
        .map_err(ApiError::from)?;
    Ok(rows.iter().map(|r| i128::from(r.counted_quota_bytes)).sum())
}

pub(crate) struct Decision {
    pub(crate) status: Option<&'static str>,
    pub(crate) event: Option<PanelEvent>,
    outcome: NodeFuseOutcome,
}

pub(crate) async fn node_fuse<C: ConnectionTrait>(
    db: &C,
    row: &node::Model,
    now: DateTime<Utc>,
) -> Result<Decision, ApiError> {
    let counted = if row.monthly_traffic_limit_bytes.is_some() {
        period_counted_bytes(db, row, now).await?
    } else {
        0
    };
    decide(row, now, counted)
}

fn decide(row: &node::Model, now: DateTime<Utc>, counted: i128) -> Result<Decision, ApiError> {
    let paused = row.status == "paused_quota";
    let action = over_limit_action_from_str(&row.over_limit_action)?;
    if let Some(limit) = row.monthly_traffic_limit_bytes
        && counted >= i128::from(limit)
    {
        // A drain may be manual. Never convert it to a quota-owned pause
        // that would disappear on rollover. Only a billing pause can be
        // cleared automatically when switching to an advisory action.
        let restore = paused.then_some("online");
        let (kind, outcome, status) = match action {
            OverLimitAction::Alert => ("node_quota_alert", NodeFuseOutcome::AlertOnly, restore),
            OverLimitAction::NoNew => ("node_quota_no_new", NodeFuseOutcome::AlertOnly, restore),
            OverLimitAction::Drain => ("node_quota_fused", NodeFuseOutcome::Fused, Some("drain")),
            OverLimitAction::Pause => (
                "node_quota_fused",
                NodeFuseOutcome::Fused,
                (row.status != "drain").then_some("paused_quota"),
            ),
        };
        // Consumers that notify once per billing period need the same local
        // boundary as the rollup, including the node's configured reset day.
        let (_, end) = node_period(row, now)?;
        let payload = serde_json::json!({
            "node_id": row.id.to_string(),
            "period_end_unix": end.timestamp(),
            "action": row.over_limit_action,
            "counted_quota_bytes": counted.to_string(),
            "monthly_traffic_limit_bytes": limit,
        });
        return Ok(Decision {
            status: status.filter(|s| *s != row.status),
            event: Some(panel_event(kind, payload, now)),
            outcome,
        });
    }
    // No persistent status records a no_new gate. Emit its release on every
    // evaluation below the limit; unchanged snapshots are hash no-ops.
    if paused || action == OverLimitAction::NoNew {
        let reason = if row.monthly_traffic_limit_bytes.is_none() {
            "limit_cleared"
        } else {
            "under_limit"
        };
        let payload = serde_json::json!({ "node_id": row.id.to_string(), "reason": reason });
        return Ok(Decision {
            status: paused.then_some("online"),
            event: Some(panel_event("node_quota_restored", payload, now)),
            outcome: NodeFuseOutcome::Restored,
        });
    }
    Ok(Decision {
        status: None,
        event: None,
        outcome: NodeFuseOutcome::Unchanged,
    })
}

/// Fold any lifecycle bump and a possible fuse change into a single write.
pub async fn evaluate_node_fuse<C: ConnectionTrait>(
    db: &C,
    node_row: &node::Model,
    now: DateTime<Utc>,
    extra_bump: bool,
    events: &mut Vec<PanelEvent>,
) -> Result<NodeFuseOutcome, ApiError> {
    let decision = node_fuse(db, node_row, now).await?;
    apply(db, node_row, now, extra_bump, events, decision).await
}

pub(crate) async fn evaluate_metered_node<C: ConnectionTrait>(
    db: &C,
    node_row: &node::Model,
    now: DateTime<Utc>,
    extra_bump: bool,
    events: &mut Vec<PanelEvent>,
    counted: i128,
) -> Result<NodeFuseOutcome, ApiError> {
    let decision = decide(node_row, now, counted)?;
    apply(db, node_row, now, extra_bump, events, decision).await
}

async fn apply<C: ConnectionTrait>(
    db: &C,
    node_row: &node::Model,
    now: DateTime<Utc>,
    extra_bump: bool,
    events: &mut Vec<PanelEvent>,
    decision: Decision,
) -> Result<NodeFuseOutcome, ApiError> {
    if extra_bump || decision.status.is_some() {
        let mut active: node::ActiveModel = node_row.clone().into();
        if let Some(status) = decision.status {
            if status == "drain" {
                events.push(panel_event(
                    "node.status_changed",
                    serde_json::json!({"node_id":node_row.id, "status":status}),
                    now,
                ));
            }
            active.status = Set(status.to_owned());
        }
        let version = node_row
            .config_version
            .checked_add(1)
            .ok_or_else(|| validation("node configuration version exhausted"))?;
        active.config_version = Set(version);
        active.update(db).await.map_err(ApiError::from)?;
    }
    events.extend(decision.event);
    Ok(decision.outcome)
}
