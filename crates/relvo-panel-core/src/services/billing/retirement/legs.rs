//! A replacement withdraws only the exact (node, leg) pairs no longer
//! present. Manual updates and automatic switches use the same locked route.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, SubsecRound, Utc};
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use super::{
    HopPositions, RouteMeta,
    timeline::{self, Interval, Timeline},
};
use crate::{
    entity::{node_group_member, retired_leg, route},
    error::ApiError,
};

type Bindings = BTreeMap<(Uuid, &'static str), Option<Uuid>>;

async fn positions(txn: &DatabaseTransaction, row: &route::Model) -> Result<Bindings, ApiError> {
    let hops = super::meta::reporting_positions(txn, row).await?;
    Ok(hops.edges())
}

async fn ingress_nodes(
    txn: &DatabaseTransaction,
    row: &route::Model,
) -> Result<Vec<Uuid>, ApiError> {
    if let Some(pin) = row.pinned_ingress_node_id {
        return Ok(vec![pin]);
    }
    Ok(node_group_member::Entity::find()
        .select_only()
        .column(node_group_member::Column::NodeId)
        .filter(node_group_member::Column::GroupId.eq(row.ingress_group_id))
        .into_tuple()
        .all(txn)
        .await?)
}

pub(crate) async fn record_replacements(
    txn: &DatabaseTransaction,
    previous: &route::Model,
    current: &route::Model,
    at: DateTime<Utc>,
) -> Result<(), ApiError> {
    let ingress_changed = previous.ingress_group_id != current.ingress_group_id
        || previous.pinned_ingress_node_id != current.pinned_ingress_node_id;
    if previous.hops_json == current.hops_json && !ingress_changed {
        return Ok(());
    }
    let mut before = positions(txn, previous).await?;
    let mut after = positions(txn, current).await?;
    if ingress_changed {
        for (row, roles) in [(previous, &mut before), (current, &mut after)] {
            for node in ingress_nodes(txn, row).await? {
                roles.insert((node, "ingress"), Some(row.ingress_group_id));
            }
        }
    }
    let mut withdrawals = Withdrawals::new(txn, at);
    let added = after
        .keys()
        .filter(|k| !before.contains_key(k))
        .copied()
        .collect();
    timeline::route_rejoins(txn, current.id, &added, withdrawals.at).await?;
    for ((node, leg), group) in before {
        let next = after.get(&(node, leg));
        if next == Some(&group) {
            continue;
        }
        withdrawals
            .push(
                previous.id,
                previous.workspace_id,
                node,
                leg,
                group,
                next.is_some(),
            )
            .await?;
    }
    withdrawals.flush().await
}

/// Each unpinned local rule lost exactly the departed members. Stream the
/// cross product in bounded inserts, even when replacing an entire group.
pub(crate) async fn record_removed_ingresses(
    txn: &DatabaseTransaction,
    group: Uuid,
    routes: &[(Uuid, Uuid)],
    removed: &[Uuid],
    at: DateTime<Utc>,
) -> Result<(), ApiError> {
    let mut withdrawals = Withdrawals::new(txn, at);
    for &(route, workspace) in routes {
        for &node in removed {
            withdrawals
                .push(route, workspace, node, "ingress", Some(group), false)
                .await?;
        }
    }
    withdrawals.flush().await
}

/// The caller already owns the group's write lock and supplies only the
/// actual departures. Never treat a stored fallback endpoint as membership.
pub(crate) async fn record_removed_hops(
    txn: &DatabaseTransaction,
    group: Uuid,
    routes: &[Uuid],
    removed: &[Uuid],
    at: DateTime<Utc>,
) -> Result<(), ApiError> {
    if removed.is_empty() {
        return Ok(());
    }
    let mut withdrawals = Withdrawals::new(txn, at);
    for chunk in routes.chunks(400) {
        let rows = route::Entity::find()
            .filter(route::Column::Id.is_in(chunk.iter().copied()))
            .all(txn)
            .await?;
        for row in rows {
            if crate::services::route::peer::paired(&row) {
                continue;
            }
            let hops = HopPositions::for_row(&row)?;
            let roles: BTreeSet<_> = hops
                .groups
                .iter()
                .filter(|(_, g)| g.id == group)
                .map(|(i, _)| hops.role(*i))
                .collect();
            for leg in roles {
                for &node in removed {
                    withdrawals
                        .push(row.id, row.workspace_id, node, leg, Some(group), false)
                        .await?;
                }
            }
        }
    }
    withdrawals.flush().await
}

/// The billing archive expires before an offline agent is guaranteed to
/// reconnect. Keep the final bindings with their original withdrawal time.
pub(super) async fn record_retirement(
    txn: &DatabaseTransaction,
    row: &route::Model,
    reporters: &super::Reporters,
    hops: Option<&HopPositions>,
) -> Result<DateTime<Utc>, ApiError> {
    let mut withdrawals = Withdrawals::new(txn, Utc::now());
    for (leg, nodes) in [
        ("ingress", &reporters.ingress),
        ("relay", &reporters.relay),
        ("egress", &reporters.egress),
    ] {
        for &node in nodes {
            let group = if leg == "ingress" {
                Some(row.ingress_group_id)
            } else {
                hops.and_then(|h| h.reporter(node, leg).and_then(|idx| h.group_at(idx)))
            };
            withdrawals
                .push(row.id, row.workspace_id, node, leg, group, false)
                .await?;
        }
    }
    withdrawals.flush().await?;
    Ok(withdrawals.at)
}

/// A later edit or delete never refreshes a previously withdrawn role.
/// Keep each still-billable interval when the same reporter rejoins.
struct Withdrawals<'a> {
    txn: &'a DatabaseTransaction,
    at: DateTime<Utc>,
    rows: Vec<(retired_leg::Model, bool)>,
}

impl<'a> Withdrawals<'a> {
    fn new(txn: &'a DatabaseTransaction, at: DateTime<Utc>) -> Self {
        Self {
            txn,
            at: at.trunc_subsecs(6),
            rows: Vec::new(),
        }
    }

    async fn push(
        &mut self,
        route: Uuid,
        workspace: Uuid,
        node: Uuid,
        role: &str,
        group: Option<Uuid>,
        switched: bool,
    ) -> Result<(), ApiError> {
        self.rows.push((
            retired_leg::Model {
                route_id: route,
                node_id: node,
                leg_role: role.to_owned(),
                workspace_id: workspace,
                group_id: group,
                previous_groups: None,
                replaced_at: self.at,
            },
            switched,
        ));
        if self.rows.len() >= 150 {
            self.flush().await?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), ApiError> {
        timeline::close(self.txn, &mut self.rows).await
    }
}

#[derive(Default)]
pub(super) struct Placements {
    pub(super) current: HashMap<Uuid, HopPositions>,
    removed: HashMap<(Uuid, Uuid), Vec<(retired_leg::Model, Timeline)>>,
}

impl Placements {
    pub(super) async fn load_removed(
        &mut self,
        txn: &DatabaseTransaction,
        routes: &[Uuid],
        nodes: &HashSet<Uuid>,
    ) -> Result<(), ApiError> {
        let rows = retired_leg::Entity::find()
            .filter(retired_leg::Column::RouteId.is_in(routes.iter().copied()))
            .filter(retired_leg::Column::NodeId.is_in(nodes.iter().copied()))
            .all(txn)
            .await?;
        for mut row in rows {
            let history = Timeline::decode(&mut row)?;
            self.removed
                .entry((row.route_id, row.node_id))
                .or_default()
                .push((row, history));
        }
        Ok(())
    }

    pub(super) fn removed_at(
        &self,
        route: Uuid,
        workspace: Option<Uuid>,
        node: Uuid,
        leg: &str,
        at: i64,
        active: bool,
    ) -> Option<Interval> {
        if !matches!(leg, "ingress" | "relay" | "egress") || node.is_nil() {
            return None;
        }
        self.removed
            .get(&(route, node))?
            .iter()
            .find(|(r, _)| workspace.is_none_or(|id| r.workspace_id == id) && r.leg_role == leg)
            .and_then(|(r, h)| h.former(r, at, active))
    }

    pub(super) fn group_for(
        &self,
        route: Option<&RouteMeta>,
        id: Uuid,
        node: Uuid,
        leg: &str,
        at: i64,
    ) -> Option<Uuid> {
        let current = route.filter(|r| self.current_reporter(r, node, leg));
        if let Some(previous) = self.removed_at(
            id,
            route.map(|r| r.workspace_id),
            node,
            leg,
            at,
            current.is_some(),
        ) {
            return previous.group;
        }
        let live = current?;
        if leg == "ingress" {
            return Some(live.ingress_group_id);
        }
        let hops = self.current.get(&id)?;
        hops.group_at(hops.reporter(node, leg)?)
    }

    pub(super) fn current_reporter(&self, route: &RouteMeta, node: Uuid, leg: &str) -> bool {
        if let Some(edges) = &route.peer_leg {
            return edges
                .iter()
                .any(|&(local, expected)| local == node && expected == leg);
        }
        let ingress = route.pinned_ingress_node_id.map_or_else(
            || route.ingress_member_node_ids.contains(&node),
            |pin| pin == node,
        );
        if leg == "ingress" {
            return ingress;
        }
        let Some(hops) = self.current.get(&route.id) else {
            return false;
        };
        !node.is_nil() && hops.reporter(node, leg).is_some()
    }
}
