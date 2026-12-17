//! Quota waterfall application inside the flush transaction.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::dto::enums::{CutoffMode, RouteLifecycleState};
use crate::error::ApiError;
use crate::services::quota::cutoff;
use crate::services::rate_calculator::{BPS_DENOMINATOR, BillingDirection, NodeBillingDirection};
use crate::traits::PanelEvent;

use super::apply::{self, RouteCounterUpdate};
use super::build::{Accepted, event};
use super::history::{GrantHistory, Interval};
use super::meta::{self, RouteMeta};
use super::retirement::Ledger;
use super::types::validation;
use super::waterfall::{self, GrantState};

#[derive(Default)]
pub(super) struct QuotaOutcome {
    pub bump_nodes: HashSet<Uuid>,
    /// Eligible metered rules and whether they are close to exhaustion.
    reporting: HashMap<Uuid, bool>,
}

impl QuotaOutcome {
    pub fn reporting_hint(
        &self,
        acc: &Accepted,
        node: Option<&meta::NodeMeta>,
    ) -> (Vec<Uuid>, bool) {
        let mut rules = Vec::new();
        let mut urgent = false;
        if node.is_some_and(|n| n.billing_direction != NodeBillingDirection::NicMaxRxTx) {
            // The audit has one row per (rule, leg). Only an ingress can
            // have positive billed bytes. Do not disclose sibling rule IDs.
            for row in &acc.audit_rows {
                if row.billed_bytes > 0
                    && let Some(near) = self.reporting.get(&row.route_id)
                {
                    rules.push(row.route_id);
                    urgent |= *near;
                }
            }
        }
        (rules, urgent)
    }
}

pub(super) async fn apply_quota(
    txn: &sea_orm::DatabaseTransaction,
    accepted: &[Accepted],
    routes: &Ledger,
    events: &mut Vec<PanelEvent>,
) -> Result<QuotaOutcome, ApiError> {
    let billed = billed_routes(accepted, routes)?;
    if billed.billed_by_route.is_empty() {
        return Ok(QuotaOutcome::default());
    }
    let mut context = load_quota_context(txn, &billed, routes).await?;
    let refresh = context.allocate(accepted, routes)?;
    let bump_nodes = apply_routes_quota(txn, &billed, routes, &context, refresh, events).await?;
    routes.periods.persist(txn, &billed.closed).await?;
    context.history.persist(txn).await?;
    persist_grant_updates(txn, &context).await?;
    Ok(QuotaOutcome {
        bump_nodes,
        reporting: reporting_hints(&billed, routes, &context),
    })
}

/// Inspect the final balances of this transaction, including allocations
/// from other routes sharing each grant. No extra queries or alert events.
fn reporting_hints(
    billed: &BilledRoutes,
    routes: &Ledger,
    context: &QuotaContext,
) -> HashMap<Uuid, bool> {
    let mut budgets = HashMap::new();
    for workspace in context.grants_by_workspace.keys() {
        let grants = context.live(workspace);
        let spent = grants.iter().fold(0_i64, |sum, grant| {
            sum.saturating_add(grant.used_bytes - context.original_used[&grant.id])
        });
        budgets.insert(*workspace, (waterfall::remaining_capacity(grants), spent));
    }
    let mut hints = HashMap::new();
    for (id, &spent) in &billed.billed_by_route {
        let Some(route) = routes.live.get(id) else {
            continue;
        };
        let shared = budgets.get(&route.workspace_id);
        let remaining = route.traffic_limit.map(|limit| {
            limit
                .saturating_sub(route.traffic_used)
                .saturating_sub(spent)
        });
        if spent == 0
            || route.lifecycle_state != RouteLifecycleState::Active
            || (remaining.is_none() && shared.is_none())
            || remaining.is_some_and(|left| left <= 0)
            || shared.is_some_and(|&(left, _)| left <= 0)
            || !additive_billing(route)
        {
            continue;
        }
        // A rate-relative threshold avoids putting a tiny or slow plan
        // into permanent one-second reporting just because it is small.
        let near = remaining.is_some_and(|left| left <= spent.saturating_mul(2))
            || shared.is_some_and(|&(left, used)| left <= used.saturating_mul(2));
        hints.insert(*id, near);
    }
    hints
}

/// Splitting a delta must not increase a max-of-directions charge or
/// introduce extra per-delta rounding of a fractional price.
fn additive_billing(route: &RouteMeta) -> bool {
    let factor = u128::try_from(route.effective_multiplier_bps).unwrap_or(0)
        * u128::try_from(route.overhead_bps).unwrap_or(0);
    route.billing_direction != BillingDirection::MaxInout
        && factor > 0
        && factor.is_multiple_of(BPS_DENOMINATOR)
}

struct BilledRoutes {
    closed: HashMap<Interval, i64>,
    earliest: i64,
    billed_by_route: HashMap<Uuid, i64>,
    reporters_by_route: HashMap<Uuid, HashSet<Uuid>>,
}

/// Billed bytes per route (ingress only, per-delta then summed)
/// plus the reporting nodes per route.
fn billed_routes(accepted: &[Accepted], routes: &Ledger) -> Result<BilledRoutes, ApiError> {
    let mut closed = HashMap::new();
    let mut earliest = i64::MAX;
    let mut billed_by_route: HashMap<Uuid, i64> = HashMap::new();
    let mut reporters_by_route: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
    for acc in accepted {
        for delta in &acc.deltas {
            if delta.row.leg_role == "ingress" {
                reporters_by_route
                    .entry(delta.row.route_id)
                    .or_default()
                    .insert(acc.node_id);
                let current = billed_by_route.entry(delta.row.route_id).or_insert(0);
                if delta.row.billed_bytes > 0 {
                    let (id, end) = routes
                        .periods
                        .counter(delta.row.route_id, delta.period_hour_unix);
                    earliest = earliest.min(delta.period_hour_unix);
                    let entry = if let Some(end) = end {
                        closed.entry((id, end)).or_insert(0)
                    } else {
                        current
                    };
                    *entry = entry
                        .checked_add(delta.row.billed_bytes)
                        .ok_or_else(|| validation("route billed sum overflow"))?;
                }
            }
        }
    }
    Ok(BilledRoutes {
        closed,
        earliest,
        billed_by_route,
        reporters_by_route,
    })
}

struct QuotaContext {
    history: GrantHistory,
    grants_by_workspace: HashMap<Uuid, Vec<GrantState>>,
    original_used: HashMap<Uuid, i64>,
    policy_cutoffs: HashMap<Uuid, CutoffMode>,
    /// Latest billed event in this workspace, independent of other queues.
    latest: HashMap<Uuid, DateTime<Utc>>,
}

impl QuotaContext {
    /// The waterfall orders expiring grants by expiry before permanent ones.
    /// Preserve all rows for persistence, even a grant spent before it expired.
    fn live(&self, workspace: &Uuid) -> &[GrantState] {
        let grants = &self.grants_by_workspace[workspace];
        let Some(at) = self.latest.get(workspace) else {
            return grants;
        };
        &grants[expired_prefix(grants, *at)..]
    }

    /// Process sample times chronologically, including old WAL items. Arrival
    /// order, unrelated reporters and the time of WAL rewrite are irrelevant.
    fn allocate(
        &mut self,
        accepted: &[Accepted],
        routes: &Ledger,
    ) -> Result<HashSet<Uuid>, ApiError> {
        let mut charges = Vec::new();
        for batch in accepted {
            for delta in &batch.deltas {
                if delta.row.billed_bytes > 0 {
                    let id = delta.row.route_id;
                    let at = DateTime::from_timestamp(delta.period_hour_unix, 0)
                        .ok_or_else(|| validation("sample time out of range"))?;
                    charges.push((
                        at,
                        routes.live.contains_key(&id),
                        id,
                        delta.row.billed_bytes,
                    ));
                }
            }
        }
        charges.sort_unstable();
        let mut refresh = HashSet::new();
        for (at, _, id, amount) in charges {
            let workspace = routes.workspace_id(&id)?;
            self.latest.insert(workspace, at);
            if let Some(grants) = self.grants_by_workspace.get_mut(&workspace) {
                let first = expired_prefix(grants, at);
                let live = &mut grants[first..];
                let changed = self.history.allocate(live, at, amount)?;
                // A draining or retired route may use the final byte while
                // no active sibling is present to emit a lifecycle event.
                if changed && waterfall::remaining_capacity(live) == 0 {
                    refresh.insert(workspace);
                }
            }
        }
        Ok(refresh)
    }
}

fn expired_prefix(grants: &[GrantState], at: DateTime<Utc>) -> usize {
    grants.partition_point(|grant| grant.expires_at.is_some_and(|end| end <= at))
}

/// Advance the locked grants of surviving batches and load their histories.
async fn load_quota_context(
    txn: &sea_orm::DatabaseTransaction,
    billed: &BilledRoutes,
    routes: &Ledger,
) -> Result<QuotaContext, ApiError> {
    let workspace_ids: HashSet<Uuid> = billed
        .billed_by_route
        .keys()
        .map(|id| routes.workspace_id(id))
        .collect::<Result<_, _>>()?;
    let mut grants_by_workspace: HashMap<Uuid, Vec<GrantState>> = HashMap::new();
    let mut original_used: HashMap<Uuid, i64> = HashMap::new();
    let mut grant_ids = Vec::new();
    for id in &workspace_ids {
        let Some(grants) = routes.grants.rows.get(id) else {
            continue;
        };
        for row in grants {
            let mut reset_at = row.reset_at;
            let mut used_bytes = row.used_bytes;
            if let Some(end) = reset_at
                && end <= routes.now
            {
                let cycle = routes.grants.cycle(row.policy_id)?;
                if cycle != crate::dto::enums::ResetCycle::None {
                    let next = crate::services::lifecycle::rollover::close_grant(
                        txn, row, cycle, end, routes.now,
                    )
                    .await?;
                    reset_at = Some(next);
                    used_bytes = 0;
                }
            }
            grant_ids.push(row.id);
            original_used.insert(row.id, used_bytes);
            grants_by_workspace
                .entry(row.workspace_id)
                .or_default()
                .push(GrantState {
                    id: row.id,
                    policy_id: row.policy_id,
                    total_bytes: row.total_bytes,
                    used_bytes,
                    reset_at,
                    expires_at: row.expires_at,
                });
        }
    }
    for grants in grants_by_workspace.values_mut() {
        waterfall::sort_waterfall(grants);
    }
    let policy_cutoffs = routes
        .grants
        .policies
        .iter()
        .map(|(id, policy)| (*id, policy.cutoff_mode))
        .collect();
    let history = GrantHistory::load(txn, &grant_ids, billed.earliest).await?;
    Ok(QuotaContext {
        history,
        grants_by_workspace,
        original_used,
        policy_cutoffs,
        latest: HashMap::new(),
    })
}

/// Apply the waterfall per billed route (in route-id order):
/// route counters, alert crossings, and take-strict quota
/// transitions. Returns nodes to bump for quota transitions.
async fn apply_routes_quota(
    txn: &sea_orm::DatabaseTransaction,
    billed: &BilledRoutes,
    routes: &Ledger,
    context: &QuotaContext,
    mut refresh: HashSet<Uuid>,
    events: &mut Vec<PanelEvent>,
) -> Result<HashSet<Uuid>, ApiError> {
    let mut route_ids: Vec<Uuid> = billed.billed_by_route.keys().copied().collect();
    // Retired usage must be visible to live routes sharing these grants
    // before their cutoff decisions, independent of relative UUID order.
    route_ids.sort_unstable_by_key(|id| (routes.live.contains_key(id), *id));
    let mut bump_nodes: HashSet<Uuid> = HashSet::new();
    for route_id in route_ids {
        let route_billed = billed.billed_by_route[&route_id];
        if route_billed == 0 {
            continue;
        }
        let Some(meta) = routes.live.get(&route_id) else {
            continue; // No lifecycle, listener, counter or alerts on retired routes.
        };
        let new_used = meta
            .traffic_used
            .checked_add(route_billed)
            .ok_or_else(|| validation("traffic_used overflow"))?;
        let now_ref = context.latest[&meta.workspace_id];
        let grants = context
            .grants_by_workspace
            .contains_key(&meta.workspace_id)
            .then(|| context.live(&meta.workspace_id));
        let grant_exhausted = grants.is_some_and(|live| waterfall::remaining_capacity(live) == 0);
        let limit_exceeded = meta.traffic_limit.is_some_and(|limit| new_used >= limit);

        // Alert crossing (strictly before -> at/after threshold).
        if let (Some(limit), Some(pct)) = (meta.traffic_limit, meta.alert_pct)
            && (1..=100).contains(&pct)
        {
            let threshold = (i128::from(limit) * i128::from(pct)) / 100;
            if i128::from(meta.traffic_used) < threshold && i128::from(new_used) >= threshold {
                events.push(event(
                    "quota_alert",
                    serde_json::json!({
                        "route_id": route_id.to_string(),
                        "traffic_alert_pct": pct,
                        "traffic_used_bytes": new_used,
                        "traffic_limit_bytes": limit,
                    }),
                    now_ref,
                ));
            }
        }

        let transition = meta.lifecycle_state == RouteLifecycleState::Active
            && (limit_exceeded || grant_exhausted);
        let lifecycle = if transition {
            Some("quota_exceeded")
        } else {
            None
        };
        apply::update_route_counters(
            txn,
            &RouteCounterUpdate {
                route_id,
                traffic_used_bytes: Some(new_used),
                lifecycle_state: lifecycle.map(|_| RouteLifecycleState::QuotaExceeded),
            },
        )
        .await
        .map_err(ApiError::from)?;

        if transition {
            if let Some(reporters) = billed.reporters_by_route.get(&route_id) {
                bump_nodes.extend(reporters.iter().copied());
            }
            refresh.remove(&meta.workspace_id);
            let cutoff = resolve_cutoff(meta, grants, &context.policy_cutoffs);
            events.push(event(
                "quota_exceeded",
                serde_json::json!({
                    "route_id": route_id.to_string(),
                    "cutoff_mode": cutoff,
                    "traffic_used_bytes": new_used,
                    "traffic_limit_bytes": meta.traffic_limit,
                    "grant_exhausted": grant_exhausted,
                }),
                now_ref,
            ));
        }
    }
    if !refresh.is_empty() {
        events.push(event(
            "config.views_changed",
            serde_json::json!({}),
            Utc::now(),
        ));
    }
    Ok(bump_nodes)
}

/// Persist grant `used_bytes` for grants whose allocation changed.
async fn persist_grant_updates(
    txn: &sea_orm::DatabaseTransaction,
    context: &QuotaContext,
) -> Result<(), ApiError> {
    for grants in context.grants_by_workspace.values() {
        for grant in grants {
            if context.original_used.get(&grant.id).copied() != Some(grant.used_bytes) {
                apply::update_grant_used(txn, grant.id, grant.used_bytes)
                    .await
                    .map_err(ApiError::from)?;
            }
        }
    }
    Ok(())
}

/// Effective cutoff for a quota transition: route override wins,
/// else the cutoff of the first grant (waterfall order) in the
/// route's workspace, else hard cut.
fn resolve_cutoff(
    route_meta: &RouteMeta,
    grants: Option<&[GrantState]>,
    policy_cutoffs: &HashMap<Uuid, CutoffMode>,
) -> CutoffMode {
    let inherited = grants
        .and_then(<[GrantState]>::first)
        .and_then(|grant| policy_cutoffs.get(&grant.policy_id))
        .copied();
    cutoff::effective(route_meta.cutoff_override, inherited)
}
