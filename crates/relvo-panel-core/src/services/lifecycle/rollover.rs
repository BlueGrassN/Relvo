//! Close and reset a locked counter atomically. Both the sweeper and an
//! arriving report may be the first writer after a scheduled reset.
//! Closed counters remain available for late WAL reports. Calendar month
//! clamping is irreversible, so keep the exact boundaries we advanced over.
use chrono::{DateTime, Utc};
use sea_orm::{ActiveModelTrait, ConnectionTrait, DbErr, EntityTrait, Set};
use uuid::Uuid;

use super::period::{advance_reset_at, initial_reset_at};
use crate::dto::enums::ResetCycle;
use crate::entity::{grant_usage_period, quota_grant, route, route_usage_period};

// Samples have whole-second precision. A fractional boundary still
// belongs to the preceding sample second.
fn end_unix(end: DateTime<Utc>) -> i64 {
    end.timestamp() + i64::from(end.timestamp_subsec_nanos() != 0)
}

fn intervals(
    cycle: ResetCycle,
    mut end: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(Vec<i64>, DateTime<Utc>), DbErr> {
    let mut periods = Vec::new();
    while end <= now {
        periods.push(end_unix(end));
        let next = advance_reset_at(cycle, end, end);
        if next <= end || periods.len() > 10_000 {
            return Err(DbErr::Custom("invalid quota reset schedule".into()));
        }
        end = next;
    }
    Ok((periods, end))
}

pub(crate) fn route_reset(
    id: Uuid,
    previous: i64,
    next: DateTime<Utc>,
    now: DateTime<Utc>,
) -> crate::traits::PanelEvent {
    super::sweep::panel_event(
        "route_counter_reset",
        serde_json::json!({
            "route_id":id, "previous_bytes":previous, "next_reset_at":next,
        }),
        now,
    )
}

pub(crate) fn grant_reset(
    id: Uuid,
    next: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> crate::traits::PanelEvent {
    super::sweep::panel_event(
        "grant_counter_reset",
        serde_json::json!({
            "grant_id":id,"next_reset_at":next,
        }),
        now,
    )
}

pub(crate) async fn close_route(
    db: &impl ConnectionTrait,
    id: Uuid,
    used: i64,
    cycle: ResetCycle,
    at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, DbErr> {
    let (ends, next) = intervals(cycle, at, now)?;
    let periods = ends
        .into_iter()
        .enumerate()
        .map(|(index, end)| route_usage_period::ActiveModel {
            route_id: Set(id),
            end_unix: Set(end),
            used_bytes: Set(if index == 0 { used } else { 0 }),
        })
        .collect::<Vec<_>>();
    for chunk in periods.chunks(200) {
        route_usage_period::Entity::insert_many(chunk.iter().cloned())
            .exec_without_returning(db)
            .await?;
    }
    route::ActiveModel {
        id: Set(id),
        traffic_used_bytes: Set(0),
        traffic_reset_at: Set(Some(next)),
        ..Default::default()
    }
    .update(db)
    .await?;
    Ok(next)
}

pub(crate) async fn close_grant(
    db: &impl ConnectionTrait,
    grant: &quota_grant::Model,
    cycle: ResetCycle,
    at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, DbErr> {
    let (ends, next) = intervals(cycle, at, now)?;
    archive_grant(db, grant, ends, Some(next)).await?;
    Ok(next)
}

/// Keep the scheduled cutoffs even if the administrator reaches the lock
/// before the sweep. The explicit reset closes the remaining partial period,
/// including for a grant without an automatic schedule.
pub(crate) async fn reset_grant_manually(
    db: &impl ConnectionTrait,
    grant: &quota_grant::Model,
    cycle: ResetCycle,
    now: DateTime<Utc>,
) -> Result<quota_grant::Model, DbErr> {
    let mut ends = match grant.reset_at {
        Some(at) if cycle != ResetCycle::None => intervals(cycle, at, now)?.0,
        _ => Vec::new(),
    };
    let cutoff = end_unix(now);
    // A sweep or another manual reset can already have closed this
    // sampling second. Reuse its boundary without replacing its usage.
    if ends.last() != Some(&cutoff)
        && (!ends.is_empty()
            || grant_usage_period::Entity::find_by_id((grant.id, cutoff))
                .one(db)
                .await?
                .is_none())
    {
        ends.push(cutoff);
    }
    archive_grant(db, grant, ends, initial_reset_at(cycle, now)).await
}

async fn archive_grant(
    db: &impl ConnectionTrait,
    grant: &quota_grant::Model,
    ends: Vec<i64>,
    next: Option<DateTime<Utc>>,
) -> Result<quota_grant::Model, DbErr> {
    let periods = ends
        .into_iter()
        .enumerate()
        .map(|(index, end)| grant_usage_period::ActiveModel {
            grant_id: Set(grant.id),
            end_unix: Set(end),
            total_bytes: Set(grant.total_bytes),
            used_bytes: Set(if index == 0 { grant.used_bytes } else { 0 }),
            expires_at: Set(grant.expires_at),
        })
        .collect::<Vec<_>>();
    for chunk in periods.chunks(200) {
        grant_usage_period::Entity::insert_many(chunk.iter().cloned())
            .exec_without_returning(db)
            .await?;
    }
    quota_grant::ActiveModel {
        id: Set(grant.id),
        used_bytes: Set(0),
        reset_at: Set(next),
        ..Default::default()
    }
    .update(db)
    .await
}
