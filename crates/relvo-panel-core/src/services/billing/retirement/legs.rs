//! A replacement withdraws only the exact (node, leg) pairs no longer
//! present. Manual updates and automatic switches use the same locked route.
use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, SubsecRound, Utc};
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect, Set,
    sea_query::OnConflict,
};
use uuid::Uuid;

use super::{HopPositions, RouteMeta};
use crate::{
    entity::{node_group_member, retired_leg, route},
    error::ApiError,
};

pub(super) fn positions(row: &route::Model) -> Result<BTreeSet<(Uuid, &'static str)>, ApiError> {
    let hops = HopPositions::for_row(row)?;
    Ok(hops
        .ids
        .iter()
        .enumerate()
        .filter(|(_, node)| !node.is_nil())
        .map(|(index, node)| {
            let leg = if hops.exit(index) { "egress" } else { "relay" };
            (*node, leg)
        })
        .collect())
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
) -> Result<(), ApiError> {
    let ingress_changed = previous.ingress_group_id != current.ingress_group_id
        || previous.pinned_ingress_node_id != current.pinned_ingress_node_id;
    if previous.hops_json == current.hops_json && !ingress_changed {
        return Ok(());
    }
    let mut before = positions(previous)?;
    let mut after = positions(current)?;
    if ingress_changed {
        for (row, roles) in [(previous, &mut before), (current, &mut after)] {
            for node in ingress_nodes(txn, row).await? {
                roles.insert((node, "ingress"));
            }
        }
    }
    let mut withdrawals = Withdrawals::new(txn);
    for &(node, leg) in before.difference(&after) {
        withdrawals
            .push(previous.id, previous.workspace_id, node, leg)
            .await?;
    }
    withdrawals.flush().await
}

/// Each unpinned local rule lost exactly the departed members. Stream the
/// cross product in bounded inserts, even when replacing an entire group.
pub(crate) async fn record_removed_ingresses(
    txn: &DatabaseTransaction,
    routes: &[(Uuid, Uuid)],
    removed: &[Uuid],
) -> Result<(), ApiError> {
    let mut withdrawals = Withdrawals::new(txn);
    for &(route, workspace) in routes {
        for &node in removed {
            withdrawals.push(route, workspace, node, "ingress").await?;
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
) -> Result<DateTime<Utc>, ApiError> {
    let mut withdrawals = Withdrawals::new(txn);
    for (leg, nodes) in [
        ("ingress", &reporters.ingress),
        ("relay", &reporters.relay),
        ("egress", &reporters.egress),
    ] {
        for &node in nodes {
            withdrawals
                .push(row.id, row.workspace_id, node, leg)
                .await?;
        }
    }
    withdrawals.flush().await?;
    Ok(withdrawals.at)
}

/// A later edit or delete never refreshes a previously withdrawn role.
/// For repeated failover cycles the latest actual withdrawal subsumes
/// earlier cutoffs, since WAL compaction can combine samples in an hour.
struct Withdrawals<'a> {
    txn: &'a DatabaseTransaction,
    at: DateTime<Utc>,
    rows: Vec<retired_leg::ActiveModel>,
}

impl<'a> Withdrawals<'a> {
    fn new(txn: &'a DatabaseTransaction) -> Self {
        Self {
            txn,
            at: Utc::now().trunc_subsecs(6),
            rows: Vec::new(),
        }
    }

    async fn push(
        &mut self,
        route: Uuid,
        workspace: Uuid,
        node: Uuid,
        role: &str,
    ) -> Result<(), ApiError> {
        self.rows.push(retired_leg::ActiveModel {
            route_id: Set(route),
            node_id: Set(node),
            leg_role: Set(role.to_owned()),
            workspace_id: Set(workspace),
            replaced_at: Set(self.at),
        });
        if self.rows.len() >= 150 {
            self.flush().await?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), ApiError> {
        use retired_leg::Column as C;
        if self.rows.is_empty() {
            return Ok(());
        }
        retired_leg::Entity::insert_many(std::mem::take(&mut self.rows))
            .on_conflict(
                OnConflict::columns([C::RouteId, C::NodeId, C::LegRole])
                    .update_column(C::ReplacedAt)
                    .to_owned(),
            )
            .exec_without_returning(self.txn)
            .await?;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Placements {
    pub(super) current: HashMap<Uuid, HopPositions>,
    removed: HashMap<(Uuid, Uuid), Vec<retired_leg::Model>>,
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
        for row in rows {
            self.removed
                .entry((row.route_id, row.node_id))
                .or_default()
                .push(row);
        }
        Ok(())
    }

    pub(super) fn removed_at(
        &self,
        route: Uuid,
        workspace: Option<Uuid>,
        node: Uuid,
        leg: &str,
    ) -> Option<DateTime<Utc>> {
        if !matches!(leg, "ingress" | "relay" | "egress") || node.is_nil() {
            return None;
        }
        self.removed
            .get(&(route, node))?
            .iter()
            .find(|r| workspace.is_none_or(|id| r.workspace_id == id) && r.leg_role == leg)
            .map(|r| r.replaced_at)
    }

    pub(super) fn current_reporter(&self, route: &RouteMeta, node: Uuid, leg: &str) -> bool {
        if let Some((local, expected)) = route.peer_leg {
            return local == node && expected == leg;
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
        let Some((last, previous)) = hops.ids.split_last() else {
            return false;
        };
        !node.is_nil()
            && match leg {
                "egress" => *last == node || (hops.weighted && previous.contains(&node)),
                "relay" => !hops.weighted && previous.contains(&node),
                "diag" => hops.ids.contains(&node),
                _ => false,
            }
    }
}
