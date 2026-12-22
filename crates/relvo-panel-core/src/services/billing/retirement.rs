//! Deleted routes have no live counter, port or lifecycle. Capture the local
//! reporting legs and resolved rates before the route FK cascades, never the
//! deployment document. Keep the same batch identity for live and late legs.
mod legs;
mod timeline;
pub(crate) use legs::{record_removed_hops, record_removed_ingresses, record_replacements};
pub(crate) use timeline::record_rejoins;

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    QueryFilter, QuerySelect, Set, Statement,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    history::{LockedGrants, RouteHistory},
    hops::HopPositions,
    meta::{self, BadMetaMap, RouteMeta},
    types::{IngestBatch, IngestItem, validation},
};
use crate::{
    entity::{node_group, retired_route, route},
    error::{ApiError, ErrorCode},
    services::{rate_calculator::BillingDirection, rollup::prune::WITHDRAWAL_RETENTION},
};

// The agent timestamps the final sample *after* reconciliation (10s default).
// Bound that lag independently from delivery of an already sampled WAL item.
const SAMPLE_GRACE_SECONDS: i64 = 60;

const AUDIT_COLUMNS: &str = "node_id, seq_id, route_id, leg_role, raw_in_bytes, raw_out_bytes, \
        wire_rx_bytes, wire_tx_bytes, diag_bytes, applied_multiplier_bps, applied_overhead_bps, billed_bytes, rate_segments";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reporters {
    ingress: BTreeSet<Uuid>,
    relay: BTreeSet<Uuid>,
    egress: BTreeSet<Uuid>,
}

impl Reporters {
    fn capture(hops: Option<&HopPositions>, meta: &RouteMeta) -> Result<Self, ApiError> {
        let mut roles = Self::default();
        if let Some(edges) = &meta.peer_leg {
            for &(local, leg) in edges {
                match leg {
                    "ingress" => roles.ingress.insert(local),
                    "relay" => roles.relay.insert(local),
                    "egress" => roles.egress.insert(local),
                    _ => return Err(validation("invalid local reporting leg")),
                };
            }
            return Ok(roles);
        }
        if let Some(pinned) = meta.pinned_ingress_node_id {
            roles.ingress.insert(pinned);
        } else {
            roles.ingress.extend(&meta.ingress_member_node_ids);
        }
        for ((node, role), _) in hops
            .ok_or_else(|| validation("missing retirement positions"))?
            .edges()
        {
            if role == "egress" {
                roles.egress.insert(node);
            } else {
                roles.relay.insert(node);
            }
        }
        Ok(roles)
    }

    fn allows(&self, node: Uuid, leg: &str) -> bool {
        !node.is_nil()
            && match leg {
                "ingress" => self.ingress.contains(&node),
                "relay" => self.relay.contains(&node),
                "egress" => self.egress.contains(&node),
                _ => false,
            }
    }
}

/// An edit locks the new ingress group during placement. Also stabilize
/// the old group's membership until commit so a concurrent addition cannot
/// receive an unpinned rule after we have captured its last reporters.
pub(crate) async fn lock_ingress(
    txn: &DatabaseTransaction,
    row: &route::Model,
) -> Result<(), ApiError> {
    if txn.get_database_backend() == DbBackend::Postgres {
        use sea_orm::QueryOrder;
        let mut groups: BTreeSet<_> = HopPositions::for_row(row)?
            .groups
            .values()
            .map(|g| g.id)
            .collect();
        if row.pinned_ingress_node_id.is_none() {
            groups.insert(row.ingress_group_id);
        }
        if groups.is_empty() {
            return Ok(());
        }
        let locked = node_group::Entity::find()
            .filter(node_group::Column::Id.is_in(groups.iter().copied()))
            .order_by_asc(node_group::Column::Id)
            .select_only()
            .column(node_group::Column::Id)
            .lock_shared()
            .into_tuple::<Uuid>()
            .all(txn)
            .await?;
        if locked.len() != groups.len() {
            return Err(validation("missing reporting group at withdrawal"));
        }
    }
    Ok(())
}

/// The caller owns the route write lock until both archive and delete commit.
pub(crate) async fn retire(
    txn: &DatabaseTransaction,
    row: &route::Model,
) -> Result<Vec<Uuid>, ApiError> {
    lock_ingress(txn, row).await?;
    let (live, bad, hops) = meta::load_routes_with_hops(txn, &HashSet::from([row.id])).await?;
    if let Some((code, message)) = bad.get(&row.id) {
        return Err(ApiError::new(*code, message.clone()));
    }
    let meta = live
        .get(&row.id)
        .ok_or_else(|| validation("missing route at retirement"))?;
    let hops = hops.get(&row.id);
    let reporters = Reporters::capture(hops, meta)?;
    let retired_at = legs::record_retirement(txn, row, &reporters, hops).await?;
    retired_route::ActiveModel {
        route_id: Set(row.id),
        workspace_id: Set(row.workspace_id),
        retired_at: Set(retired_at),
        billing_direction: Set(meta.billing_direction.to_string()),
        applied_multiplier_bps: Set(i32::try_from(meta.effective_multiplier_bps)
            .map_err(|_| validation("invalid multiplier at retirement"))?),
        applied_overhead_bps: Set(i32::try_from(meta.overhead_bps)
            .map_err(|_| validation("invalid overhead at retirement"))?),
        reporters: Set(serde_json::to_value(&reporters)
            .map_err(|_| ApiError::internal("could not encode route reporters"))?),
    }
    .insert(txn)
    .await?;

    // Keep the audit history available after the route is removed.
    let backend = txn.get_database_backend();
    let bind = if backend == DbBackend::Postgres {
        "$1"
    } else {
        "?"
    };
    txn.execute_raw(Statement::from_sql_and_values(
        backend,
        format!("INSERT INTO late_traffic_delta ({AUDIT_COLUMNS}) SELECT {AUDIT_COLUMNS} FROM traffic_delta WHERE route_id = {bind}"),
        [row.id.into()],
    )).await?;
    Ok(reporters
        .ingress
        .into_iter()
        .chain(reporters.relay)
        .chain(reporters.egress)
        .collect())
}

#[derive(Clone, Copy)]
pub(super) struct Rates {
    pub(super) billing_direction: BillingDirection,
    pub(super) effective_multiplier_bps: i64,
    pub(super) overhead_bps: i64,
}

struct ArchivedRoute {
    workspace_id: Uuid,
    retired_at: DateTime<Utc>,
    reporters: Reporters,
    rates: Rates,
}

impl TryFrom<retired_route::Model> for ArchivedRoute {
    type Error = ApiError;

    fn try_from(row: retired_route::Model) -> Result<Self, ApiError> {
        Ok(Self {
            workspace_id: row.workspace_id,
            retired_at: row.retired_at,
            reporters: serde_json::from_value(row.reporters)
                .map_err(|_| validation("invalid retired reporting legs"))?,
            rates: Rates {
                billing_direction: row
                    .billing_direction
                    .parse()
                    .map_err(|_| validation("invalid retired billing direction"))?,
                effective_multiplier_bps: i64::from(row.applied_multiplier_bps),
                overhead_bps: i64::from(row.applied_overhead_bps),
            },
        })
    }
}

/// Keep historical records out of the live metadata cache and route updates.
pub(super) struct Ledger {
    pub(super) live: HashMap<Uuid, RouteMeta>,
    retired: HashMap<Uuid, ArchivedRoute>,
    bad: BadMetaMap,
    placements: legs::Placements,
    snapshots: super::snapshots::Snapshots,
    pub(super) now: DateTime<Utc>,
    pub(super) periods: RouteHistory,
    pub(super) grants: LockedGrants,
}

impl Ledger {
    pub(super) async fn load(
        txn: &DatabaseTransaction,
        ids: &HashSet<Uuid>,
        nodes: &HashSet<Uuid>,
        earliest: i64,
    ) -> Result<Self, ApiError> {
        let mut live = HashMap::new();
        let mut retired = HashMap::new();
        let mut placements = legs::Placements::default();
        let mut snapshots = super::snapshots::Snapshots::default();
        let mut bad = BadMetaMap::new();
        let distinct: Vec<_> = ids.iter().copied().collect();
        for chunk in distinct.chunks(500) {
            let current = chunk.iter().copied().collect::<HashSet<_>>();
            let (routes, failures, hops) = meta::load_routes_with_hops(txn, &current).await?;
            placements.current.extend(hops);
            placements.load_removed(txn, chunk, nodes).await?;
            snapshots.load(txn, chunk, earliest).await?;
            live.extend(routes);
            bad.extend(failures);
            let rows = retired_route::Entity::find()
                .filter(retired_route::Column::RouteId.is_in(chunk.iter().copied()))
                .all(txn)
                .await?;
            for row in rows {
                let id = row.route_id;
                // No generation is present on the wire. A restored or
                // imported UUID collision must never charge the new owner.
                if live.remove(&id).is_some() {
                    bad.insert(
                        id,
                        (
                            ErrorCode::Conflict,
                            "ambiguous route billing identity".into(),
                        ),
                    );
                    continue;
                }
                match ArchivedRoute::try_from(row) {
                    Ok(meta) => {
                        retired.insert(id, meta);
                    }
                    Err(error) => {
                        bad.insert(id, (error.code, error.message));
                    }
                }
            }
        }
        Ok(Self {
            live,
            retired,
            bad,
            placements,
            snapshots,
            now: Utc::now(),
            periods: RouteHistory::default(),
            grants: LockedGrants::default(),
        })
    }

    /// Only a confirmed previous reporter with a valid timestamp can produce
    /// a quarantined sample. Invalid or unbound reports still fail the batch.
    pub(super) fn quarantine(
        &self,
        batch: &IngestBatch,
        item: &IngestItem,
    ) -> Result<Option<serde_json::Value>, ApiError> {
        let id = &item.route_id;
        if let Some((code, message)) = self.bad.get(id) {
            return Err(ApiError::new(*code, message.clone()));
        }
        let node = batch.node_id;
        let role = &item.leg_role;
        let retired = self.retired.get(id);
        let event = item.period_hour_unix;
        let active = self
            .live
            .get(id)
            .is_some_and(|r| self.placements.current_reporter(r, node, role));
        let workspace = self
            .live
            .get(id)
            .map(|r| r.workspace_id)
            .or_else(|| retired.map(|r| r.workspace_id));
        let previous = self
            .placements
            .removed_at(*id, workspace, node, role, event, active);
        if let Some(live) = self.live.get(id) {
            if active && previous.is_none() {
                return Ok(None);
            }
            if live.peer_leg.is_some() {
                return Err(ApiError::forbidden(
                    "wrong local reporter or leg for peer agreement",
                ));
            }
        }
        let deadline = previous
            .map(|part| part.until)
            .into_iter()
            .chain(
                retired
                    .filter(|old| old.reporters.allows(node, role))
                    .map(|old| old.retired_at),
            )
            .min()
            .ok_or_else(|| {
                if workspace.is_none() {
                    validation("batch references unknown route")
                } else {
                    ApiError::forbidden("unbound route reporter or leg")
                }
            })?;
        let reported = batch.reported_at_unix;
        if deadline > self.now
            || reported > self.now.timestamp() + SAMPLE_GRACE_SECONDS
            || event > reported
        {
            return Err(validation("outside retired route accounting window"));
        }
        let cutoff = self.now - WITHDRAWAL_RETENTION;
        // Without a live route or billing archive the binding authorizes
        // isolation only, never charges to a route, node or workspace.
        let reason = if workspace.is_none() || deadline < cutoff || event < cutoff.timestamp() {
            "withdrawal_window_expired"
        } else if event > deadline.timestamp() + SAMPLE_GRACE_SECONDS {
            "sample_after_withdrawal"
        } else {
            return Ok(None);
        };
        Ok(Some(serde_json::json!({
            "reason": reason,
            "withdrawn_at": deadline,
            "sample": item,
        })))
    }

    pub(super) fn reporting_group(&self, id: Uuid, node: Uuid, leg: &str, at: i64) -> Option<Uuid> {
        self.placements
            .group_for(self.live.get(&id), id, node, leg, at)
    }

    pub(super) fn period(
        &self,
        id: &Uuid,
        at: i64,
    ) -> Result<super::snapshots::Period<'_>, ApiError> {
        let live_ref = self.live.get(id).and_then(|r| r.external_ref.as_deref());
        self.snapshots
            .period(*id, self.workspace_id(id)?, at, self.rates(id)?, live_ref)
    }

    fn rates(&self, id: &Uuid) -> Result<Rates, ApiError> {
        if let Some(route) = self.live.get(id) {
            return Ok(Rates {
                billing_direction: route.billing_direction,
                effective_multiplier_bps: route.effective_multiplier_bps,
                overhead_bps: route.overhead_bps,
            });
        }
        self.retired
            .get(id)
            .map(|old| old.rates)
            .ok_or_else(|| validation("unknown route in billing"))
    }

    pub(super) fn workspace_id(&self, id: &Uuid) -> Result<Uuid, ApiError> {
        self.live
            .get(id)
            .map(|r| r.workspace_id)
            .or_else(|| self.retired.get(id).map(|r| r.workspace_id))
            .ok_or_else(|| validation("missing route billing workspace"))
    }
}
