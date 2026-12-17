//! Per-counter closed intervals for WAL replay. Read the periods that
//! intersect this flush once, under the same parent locks as the live
//! counters. A rule and its grants can have independent reset schedules.
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use uuid::Uuid;

use super::build::Accepted;
use super::meta::{self, RouteMeta};
use super::retirement::Ledger;
use super::types::validation;
use super::waterfall::{self, GrantState};
use crate::dto::enums::ResetCycle;
use crate::entity::{grant_usage_period, quota_grant, quota_policy, route_usage_period};
use crate::error::{ApiError, ErrorCode};
use crate::services::lifecycle::{period::advance_reset_at, rollover};

/// Lock in ID order once. The pending-reset check and the eventual
/// waterfall must both see the same grant balances and schedules.
#[derive(Default)]
pub(super) struct LockedGrants {
    pub rows: HashMap<Uuid, Vec<quota_grant::Model>>,
    pub policies: HashMap<Uuid, quota_policy::Model>,
}

impl LockedGrants {
    pub async fn load(
        db: &impl ConnectionTrait,
        accepted: &[Accepted],
        routes: &Ledger,
    ) -> Result<Self, ApiError> {
        let workspaces: HashSet<_> = accepted
            .iter()
            .flat_map(|a| &a.deltas)
            .filter(|s| s.row.leg_role == "ingress")
            .map(|s| routes.workspace_id(&s.row.route_id))
            .collect::<Result<_, _>>()?;
        let grants = meta::load_grants_for_workspaces(db, &workspaces).await?;
        let policy_ids: HashSet<_> = grants.iter().map(|g| g.policy_id).collect();
        let policies = meta::load_policies(db, &policy_ids).await?;
        let mut rows = HashMap::<_, Vec<_>>::new();
        for grant in grants {
            rows.entry(grant.workspace_id).or_default().push(grant);
        }
        Ok(Self { rows, policies })
    }

    pub fn cycle(&self, id: Uuid) -> Result<ResetCycle, ApiError> {
        let policy = self
            .policies
            .get(&id)
            .ok_or_else(|| validation("unknown grant policy"))?;
        crate::services::quota::model::parse_enum(&policy.reset_cycle, "reset_cycle", policy.id)
    }
}

/// A fast agent may sample the next period while the panel is still in
/// the old one. Leave only affected batches in the WAL, without a receipt.
/// A clock difference within a period needs no delay.
pub(super) fn check_pending_reset(routes: &Ledger, id: Uuid, sample: i64) -> Result<(), ApiError> {
    if sample <= routes.now.timestamp() {
        return Ok(());
    }
    let at = DateTime::from_timestamp(sample, 0)
        .ok_or_else(|| validation("sample time out of range"))?;
    let crosses = |cycle, anchor| {
        cycle != ResetCycle::None && advance_reset_at(cycle, anchor, routes.now) <= at
    };
    let retry = || {
        ApiError::new(
            ErrorCode::RateLimited,
            "sample crosses a pending reset, retry after reset",
        )
    };
    if let Some(route) = routes.live.get(&id)
        && let Some(end) = route.traffic_reset_at
        && crosses(route.traffic_reset_cycle, end)
    {
        return Err(retry());
    }
    if let Some(grants) = routes.grants.rows.get(&routes.workspace_id(&id)?) {
        for grant in grants {
            if let Some(end) = grant.reset_at
                && grant.expires_at.is_none_or(|expiry| expiry > at)
                && crosses(routes.grants.cycle(grant.policy_id)?, end)
            {
                return Err(retry());
            }
        }
    }
    Ok(())
}

pub(super) type Interval = (Uuid, i64);
pub(super) type RouteCounter = (Uuid, Option<i64>);

fn lookup<T>(rows: &BTreeMap<Interval, T>, id: Uuid, sample: i64) -> Option<Interval> {
    rows.range((id, sample.checked_add(1)?)..=(id, i64::MAX))
        .next()
        .map(|(&key, _)| key)
}

#[derive(Default)]
pub(super) struct RouteHistory(BTreeMap<Interval, i64>);

impl RouteHistory {
    pub async fn load(
        db: &impl ConnectionTrait,
        accepted: &[Accepted],
        routes: &mut HashMap<Uuid, RouteMeta>,
        now: DateTime<Utc>,
    ) -> Result<Self, ApiError> {
        let mut earliest = i64::MAX;
        let mut ids = HashSet::new();
        for sample in accepted.iter().flat_map(|a| &a.deltas) {
            if sample.row.billed_bytes > 0 && routes.contains_key(&sample.row.route_id) {
                ids.insert(sample.row.route_id);
                earliest = earliest.min(sample.period_hour_unix);
            }
        }
        let mut periods = BTreeMap::new();
        for id in &ids {
            let route = routes
                .get_mut(id)
                .ok_or_else(|| ApiError::internal("missing locked billing route"))?;
            if let Some(end) = route.traffic_reset_at
                && route.traffic_reset_cycle != ResetCycle::None
                && end <= now
            {
                let next = rollover::close_route(
                    db,
                    *id,
                    route.traffic_used,
                    route.traffic_reset_cycle,
                    end,
                    now,
                )
                .await?;
                route.traffic_used = 0;
                route.traffic_reset_at = Some(next);
            }
        }
        for chunk in ids.into_iter().collect::<Vec<_>>().chunks(500) {
            let rows = route_usage_period::Entity::find()
                .filter(route_usage_period::Column::RouteId.is_in(chunk.iter().copied()))
                .filter(route_usage_period::Column::EndUnix.gt(earliest))
                .all(db)
                .await?;
            for row in rows {
                periods.insert((row.route_id, row.end_unix), row.used_bytes);
            }
        }
        Ok(Self(periods))
    }

    pub fn counter(&self, route: Uuid, sample: i64) -> RouteCounter {
        (route, lookup(&self.0, route, sample).map(|(_, end)| end))
    }

    pub fn used(&self, id: Interval) -> Result<i64, ApiError> {
        self.0
            .get(&id)
            .copied()
            .ok_or_else(|| ApiError::internal("missing closed route period"))
    }

    pub async fn persist(
        &self,
        db: &impl ConnectionTrait,
        charges: &HashMap<Interval, i64>,
    ) -> Result<(), ApiError> {
        for (&key, amount) in charges {
            let used = self
                .used(key)?
                .checked_add(*amount)
                .ok_or_else(|| validation("closed route traffic overflow"))?;
            route_usage_period::ActiveModel {
                route_id: Set(key.0),
                end_unix: Set(key.1),
                used_bytes: Set(used),
            }
            .update(db)
            .await?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct GrantHistory {
    periods: BTreeMap<Interval, grant_usage_period::Model>,
    modified: HashSet<Interval>,
}

impl GrantHistory {
    pub async fn load(
        db: &impl ConnectionTrait,
        ids: &[Uuid],
        earliest: i64,
    ) -> Result<Self, ApiError> {
        let mut history = Self::default();
        for chunk in ids.chunks(500) {
            for row in grant_usage_period::Entity::find()
                .filter(grant_usage_period::Column::GrantId.is_in(chunk.iter().copied()))
                .filter(grant_usage_period::Column::EndUnix.gt(earliest))
                .all(db)
                .await?
            {
                history.periods.insert((row.grant_id, row.end_unix), row);
            }
        }
        Ok(history)
    }

    /// Return whether any *current* grant changed. When a periodic grant has
    /// already reset, use its old balance before consuming permanent credit.
    pub fn allocate(
        &mut self,
        grants: &mut [GrantState],
        at: DateTime<Utc>,
        amount: i64,
    ) -> Result<bool, ApiError> {
        let ts = at.timestamp();
        if self.periods.is_empty()
            || !grants
                .iter()
                .any(|g| lookup(&self.periods, g.id, ts).is_some())
        {
            return Ok(!waterfall::allocate(grants, amount).0.is_empty());
        }
        let mut historical = grants.to_vec();
        for grant in &mut historical {
            if let Some(key) = lookup(&self.periods, grant.id, ts) {
                let period = self
                    .periods
                    .get(&key)
                    .ok_or_else(|| ApiError::internal("missing closed grant period"))?;
                grant.reset_at = DateTime::from_timestamp(period.end_unix, 0);
                grant.total_bytes = period.total_bytes;
                grant.used_bytes = period.used_bytes;
            }
        }
        waterfall::sort_waterfall(&mut historical);
        waterfall::allocate(&mut historical, amount);
        let mut changed = false;
        let balances: HashMap<_, _> = historical
            .into_iter()
            .map(|g| (g.id, g.used_bytes))
            .collect();
        for grant in grants {
            let used = balances
                .get(&grant.id)
                .copied()
                .ok_or_else(|| ApiError::internal("missing allocated balance"))?;
            if let Some(key) = lookup(&self.periods, grant.id, ts) {
                let period = self
                    .periods
                    .get_mut(&key)
                    .ok_or_else(|| ApiError::internal("missing closed grant period"))?;
                if used != period.used_bytes {
                    period.used_bytes = used;
                    self.modified.insert(key);
                }
            } else if grant.used_bytes != used {
                grant.used_bytes = used;
                changed = true;
            }
        }
        Ok(changed)
    }

    pub async fn persist(&self, db: &impl ConnectionTrait) -> Result<(), ApiError> {
        for key in &self.modified {
            let period = self
                .periods
                .get(key)
                .ok_or_else(|| ApiError::internal("missing modified grant period"))?;
            grant_usage_period::ActiveModel {
                grant_id: Set(key.0),
                end_unix: Set(key.1),
                used_bytes: Set(period.used_bytes),
                ..Default::default()
            }
            .update(db)
            .await?;
        }
        Ok(())
    }
}
