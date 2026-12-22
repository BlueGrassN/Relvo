//! A node may leave, rejoin or change groups without changing its leg role.
//! WAL timestamps are UTC seconds. A replacement applies at the start of its
//! second, so several writes within the same second have just one final owner.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    IntoActiveModel, QueryFilter, QueryOrder, QuerySelect, sea_query::OnConflict,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{WITHDRAWAL_RETENTION, meta, validation};
use crate::{
    entity::retired_leg::{Column as C, Entity, Model},
    error::ApiError,
};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Interval {
    since: i64,
    pub until: DateTime<Utc>,
    pub group: Option<Uuid>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Timeline {
    since: i64,
    closed: Vec<Interval>,
    rejoined: Option<i64>,
}

impl Timeline {
    pub(super) fn decode(row: &mut Model) -> Result<Self, ApiError> {
        let Some(value) = row.previous_groups.take() else {
            return Ok(Self::default());
        };
        let invalid = || validation("invalid reporter group timeline");
        let value: Self = serde_json::from_value(value).map_err(|_| invalid())?;
        let mut start = 0;
        for part in &value.closed {
            if part.since < start || part.since >= part.until.timestamp() {
                return Err(invalid());
            }
            start = part.until.timestamp();
        }
        if value.since < start
            || value.since > row.replaced_at.timestamp()
            || value
                .rejoined
                .is_some_and(|at| at < row.replaced_at.timestamp())
        {
            return Err(invalid());
        }
        Ok(value)
    }

    fn encode(&self, row: &mut Model) -> Result<(), ApiError> {
        row.previous_groups = if self.closed.is_empty()
            && self.since == 0
            && self.rejoined.is_none()
        {
            None
        } else {
            Some(serde_json::to_value(self).map_err(|_| validation("invalid reporter history"))?)
        };
        Ok(())
    }

    /// A sample in a gap is checked against the preceding withdrawal,
    /// including the usual last-sample grace. Rejoining cannot renew that grace.
    pub(super) fn former(&self, row: &Model, at: i64, active: bool) -> Option<Interval> {
        if active && at >= self.rejoined.unwrap_or_else(|| row.replaced_at.timestamp()) {
            return None;
        }
        if at < self.since {
            let index = self.closed.partition_point(|interval| interval.since <= at);
            if let Some(previous) = index.checked_sub(1).and_then(|i| self.closed.get(i)) {
                return Some(*previous);
            }
        }
        Some(Interval {
            since: self.since,
            until: row.replaced_at,
            group: row.group_id,
        })
    }

    // Keep the final predecessor when a gap spans the retention boundary.
    // Its deadline can still disqualify a newer sample in that gap.
    fn trim(&mut self, cutoff: DateTime<Utc>) {
        let boundary = self
            .closed
            .partition_point(|v| v.since < cutoff.timestamp());
        let remove = if self.since < cutoff.timestamp() {
            boundary
        } else {
            boundary.saturating_sub(1)
        };
        self.closed.drain(..remove);
    }

    fn replace(&mut self, old: &Model, now: DateTime<Utc>) -> Result<(), ApiError> {
        let next = self
            .rejoined
            .take()
            .unwrap_or_else(|| old.replaced_at.timestamp());
        if next > now.timestamp() {
            return Err(validation("reporter binding clock moved backwards"));
        }
        let cutoff = now - WITHDRAWAL_RETENTION;
        self.trim(cutoff);
        // No representable sample falls in an empty interval. Keep the first
        // predecessor across multiple same-second replacements.
        if next >= cutoff.timestamp() && self.since < old.replaced_at.timestamp() {
            self.closed.push(Interval {
                since: self.since,
                until: old.replaced_at,
                group: old.group_id,
            });
        }
        self.since = next;
        Ok(())
    }
}

const CHUNK: usize = 140; // Seven columns, below SQLite's 999-parameter limit.
type Key = (Uuid, Uuid, String);
fn key(row: &Model) -> Key {
    (row.route_id, row.node_id, row.leg_role.clone())
}

async fn select(tx: &DatabaseTransaction, filter: Condition) -> Result<Vec<Model>, ApiError> {
    let mut query = Entity::find().filter(filter);
    if tx.get_database_backend() == DbBackend::Postgres {
        query = query
            .order_by_asc(C::RouteId)
            .order_by_asc(C::NodeId)
            .order_by_asc(C::LegRole)
            .lock_exclusive();
    }
    Ok(query.all(tx).await?)
}

async fn save(tx: &DatabaseTransaction, rows: Vec<Model>) -> Result<(), ApiError> {
    if rows.is_empty() {
        return Ok(());
    }
    Entity::insert_many(rows.into_iter().map(IntoActiveModel::into_active_model))
        .on_conflict(
            OnConflict::columns([C::RouteId, C::NodeId, C::LegRole])
                .update_columns([C::ReplacedAt, C::GroupId, C::PreviousGroups])
                .to_owned(),
        )
        .exec_without_returning(tx)
        .await?;
    Ok(())
}

pub(super) async fn close(
    tx: &DatabaseTransaction,
    rows: &mut Vec<(Model, bool)>,
) -> Result<(), ApiError> {
    for chunk in rows.chunks_mut(CHUNK) {
        let filter = chunk.iter().fold(Condition::any(), |q, (r, _)| {
            q.add(
                Condition::all()
                    .add(C::RouteId.eq(r.route_id))
                    .add(C::NodeId.eq(r.node_id))
                    .add(C::LegRole.eq(&r.leg_role)),
            )
        });
        let mut prior: HashMap<_, _> = select(tx, filter)
            .await?
            .into_iter()
            .map(|r| (key(&r), r))
            .collect();
        let mut updates = Vec::new();
        for (row, switched) in chunk {
            let mut history = Timeline::default();
            if let Some(mut old) = prior.remove(&key(row)) {
                if old.workspace_id != row.workspace_id {
                    return Err(validation("ambiguous reporter ownership"));
                }
                history = Timeline::decode(&mut old)?;
                history.replace(&old, row.replaced_at)?;
            }
            if *switched {
                history.rejoined = Some(row.replaced_at.timestamp());
            }
            history.encode(row)?;
            updates.push(row.clone());
        }
        save(tx, updates).await?;
    }
    rows.clear();
    Ok(())
}

async fn open(
    tx: &DatabaseTransaction,
    rows: Vec<Model>,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let mut updates = Vec::new();
    for mut row in rows {
        let mut history = Timeline::decode(&mut row)?;
        if history.rejoined.is_some() {
            continue;
        }
        if now.timestamp() < row.replaced_at.timestamp() {
            return Err(validation("reporter rejoin clock moved backwards"));
        }
        history.trim(now - WITHDRAWAL_RETENTION);
        history.rejoined = Some(now.timestamp());
        history.encode(&mut row)?;
        updates.push(row);
        if updates.len() == CHUNK {
            save(tx, std::mem::take(&mut updates)).await?;
        }
    }
    save(tx, updates).await
}

pub(super) async fn route_rejoins(
    tx: &DatabaseTransaction,
    id: Uuid,
    nodes: &BTreeSet<(Uuid, &'static str)>,
    at: DateTime<Utc>,
) -> Result<(), ApiError> {
    if nodes.is_empty() {
        return Ok(());
    }
    let mut rows = select(tx, Condition::all().add(C::RouteId.eq(id))).await?;
    rows.retain(|r| {
        nodes
            .iter()
            .any(|(node, role)| *node == r.node_id && *role == r.leg_role)
    });
    open(tx, rows, at).await
}

/// Called only for members added by this transaction. A node may have
/// retired positions in unrelated routes. Check both the new binding and
/// the live role to avoid refreshing any unrelated deadline.
pub(crate) async fn record_rejoins(
    tx: &DatabaseTransaction,
    group: Uuid,
    added: &[Uuid],
    at: DateTime<Utc>,
) -> Result<(), ApiError> {
    for part in added.chunks(400) {
        let rows = select(
            tx,
            Condition::all().add(C::NodeId.is_in(part.iter().copied())),
        )
        .await?;
        let mut by_route = BTreeMap::<_, Vec<_>>::new();
        for row in rows {
            by_route.entry(row.route_id).or_default().push(row);
        }
        for ids in by_route.keys().copied().collect::<Vec<_>>().chunks(400) {
            let (live, _, positions) =
                meta::load_routes_with_hops(tx, &ids.iter().copied().collect::<HashSet<_>>())
                    .await?;
            let mut matching = Vec::new();
            for id in ids {
                let Some(route) = live.get(id).filter(|r| r.peer_leg.is_none()) else {
                    continue;
                };
                for row in by_route.remove(id).unwrap_or_default() {
                    let bound = if row.leg_role == "ingress" {
                        route.ingress_group_id == group && route.pinned_ingress_node_id.is_none()
                    } else {
                        positions.get(id).is_some_and(|h| {
                            h.reporter(row.node_id, &row.leg_role)
                                .and_then(|idx| h.group_at(idx))
                                == Some(group)
                        })
                    };
                    if bound && row.workspace_id == route.workspace_id {
                        matching.push(row);
                    }
                }
            }
            open(tx, matching, at).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
