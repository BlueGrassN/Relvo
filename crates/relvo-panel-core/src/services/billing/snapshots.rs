//! Base charge terms are time-dependent. One cut is the effective ingress
//! direction, folded path multiplier and header correction at a UTC second.
//! Preserve reference changes without splitting the price interval.
//! Store only actual changes, inside the topology transaction.
use std::collections::HashMap;

use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, IntoActiveModel, QueryFilter, QueryOrder,
    sea_query::{Alias, Expr, ExprTrait, OnConflict, Query},
};
use uuid::Uuid;

use super::{meta::RouteMeta, retirement::Rates, types::validation};
use crate::{
    entity::route_rate_snapshot::{Column as C, Entity, Model},
    error::ApiError,
};

pub(super) struct Period<'a> {
    pub start: i64,
    pub end: i64,
    pub terms: Rates,
    pub external_ref: Option<&'a str>,
}

#[derive(Default)]
pub(super) struct Snapshots(HashMap<Uuid, Vec<Model>>);

impl Snapshots {
    /// Fetch only the rate at the earliest event and subsequent versions,
    /// independent of how long active routes have been accumulating history.
    pub(super) async fn load(
        &mut self,
        db: &impl ConnectionTrait,
        ids: &[Uuid],
        from: i64,
    ) -> Result<(), ApiError> {
        let prev = Alias::new("previous");
        let before = Query::select()
            .column((prev.clone(), C::EffectiveFrom))
            .from_as(Entity, prev.clone())
            .and_where(Expr::col((prev.clone(), C::RouteId)).equals((Entity, C::RouteId)))
            .and_where(Expr::col((prev.clone(), C::EffectiveFrom)).lt(from))
            .order_by((prev, C::EffectiveFrom), sea_orm::Order::Desc)
            .limit(1)
            .to_owned();
        let rows = Entity::find()
            .filter(C::RouteId.is_in(ids.iter().copied()))
            .filter(
                Condition::any()
                    .add(C::EffectiveFrom.gte(from))
                    .add(C::EffectiveFrom.in_subquery(before)),
            )
            .order_by_asc(C::EffectiveFrom)
            .all(db)
            .await?;
        for row in rows {
            self.0.entry(row.route_id).or_default().push(row);
        }
        Ok(())
    }

    pub(super) fn period<'a>(
        &'a self,
        id: Uuid,
        workspace: Uuid,
        at: i64,
        fallback: Rates,
        live_ref: Option<&'a str>,
    ) -> Result<Period<'a>, ApiError> {
        let Some(rows) = self.0.get(&id) else {
            return Ok(Period {
                start: 0,
                end: i64::MAX,
                terms: fallback,
                external_ref: live_ref,
            });
        };
        let next = rows.partition_point(|v| v.effective_from <= at);
        let Some(row) = next.checked_sub(1).and_then(|index| rows.get(index)) else {
            return Err(validation("missing base charge terms for this sample"));
        };
        if row.workspace_id != workspace
            || row.rate_from < 0
            || row.rate_from > row.effective_from
            || row.applied_multiplier_bps < 0
            || row.applied_overhead_bps <= 0
        {
            return Err(validation("invalid historical charge terms"));
        }
        let rate_end = next + rows[next..].partition_point(|r| r.rate_from == row.rate_from);
        Ok(Period {
            start: row.rate_from,
            end: rows.get(rate_end).map_or(i64::MAX, |r| r.rate_from),
            external_ref: row.external_ref.as_deref(),
            terms: Rates {
                billing_direction: row
                    .billing_direction
                    .parse()
                    .map_err(|_| validation("invalid historical charge direction"))?,
                effective_multiplier_bps: i64::from(row.applied_multiplier_bps),
                overhead_bps: i64::from(row.applied_overhead_bps),
            },
        })
    }
}

pub(super) async fn record(
    db: &impl ConnectionTrait,
    routes: HashMap<Uuid, RouteMeta>,
    at: i64,
) -> Result<(), ApiError> {
    if routes.is_empty() {
        return Ok(());
    }
    let mut ids = routes.keys().copied().collect::<Vec<_>>();
    ids.sort_unstable();
    let mut prior = Snapshots::default();
    prior.load(db, &ids, i64::MAX).await?;
    let mut changed = Vec::new();
    for id in ids {
        let r = &routes[&id];
        let mut next = Model {
            route_id: id,
            workspace_id: r.workspace_id,
            effective_from: 0,
            rate_from: 0,
            external_ref: r.external_ref.clone(),
            billing_direction: r.billing_direction.to_string(),
            applied_multiplier_bps: i32::try_from(r.effective_multiplier_bps)
                .map_err(|_| validation("invalid multiplier"))?,
            applied_overhead_bps: i32::try_from(r.overhead_bps)
                .map_err(|_| validation("invalid header correction"))?,
        };
        if let Some(last) = prior.0.get(&id).and_then(|v| v.last()) {
            if last.workspace_id != r.workspace_id || last.effective_from > at {
                return Err(validation("conflicting historical charge terms"));
            }
            if next.billing_direction == last.billing_direction
                && next.applied_multiplier_bps == last.applied_multiplier_bps
                && next.applied_overhead_bps == last.applied_overhead_bps
            {
                if next.external_ref == last.external_ref {
                    continue;
                }
                next.rate_from = last.rate_from;
            } else {
                next.rate_from = at;
            }
            next.effective_from = at;
        }
        changed.push(next);
    }
    // Several administrative edits within a measurement second take effect
    // together. Already committed samples always retain their own receipt.
    for chunk in changed.chunks(120) {
        Entity::insert_many(
            chunk
                .iter()
                .cloned()
                .map(IntoActiveModel::into_active_model),
        )
        .on_conflict(
            OnConflict::columns([C::RouteId, C::EffectiveFrom])
                .update_columns([
                    C::RateFrom,
                    C::ExternalRef,
                    C::BillingDirection,
                    C::AppliedMultiplierBps,
                    C::AppliedOverheadBps,
                ])
                .to_owned(),
        )
        .exec_without_returning(db)
        .await?;
    }
    Ok(())
}
