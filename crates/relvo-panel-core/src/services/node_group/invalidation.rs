//! A membership change can change which *other nodes* may accept this
//! member. Resolve dependencies before committing the mutation rather
//! than relying on a best-effort post-commit lookup of former members.
use std::collections::BTreeSet;

use chrono::Utc;
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use super::NodeGroupService;
use crate::entity::{node_group_member, route};
use crate::error::ApiError;
use crate::services::{
    billing::{meta::ensure_billable, retirement::record_removed_ingresses},
    node::bump_node_versions,
    route::peer,
};
use crate::traits::PanelEvent;

impl NodeGroupService {
    /// Send a topology-free resync hint. This bus also feeds the web SSE:
    /// never publish predecessor lists, hop credentials or cross-tenant IDs.
    pub(super) async fn finish_change(&self) {
        self.bump_cluster();
        if let Some(bus) = &self.event_bus {
            let event = PanelEvent {
                event_id: Uuid::new_v4(),
                event_type: "config.views_changed".to_owned(),
                actor_id: None,
                payload: serde_json::json!({}),
                occurred_at_unix: Utc::now().timestamp(),
            };
            if let Err(err) = bus.publish(event).await {
                tracing::warn!(error = %err, "group configuration resync publish failed");
            }
        }
    }
}

/// The old/new union includes removed ingress members. Include every
/// participating node of tunnel routes whose ingress group changed, and
/// routes whose receiving hop may have gained/lost an eligible group.
/// Read only the topology columns; collect group members in bounded batches.
pub(super) async fn invalidate(
    txn: &DatabaseTransaction,
    group: Uuid,
    touched: &[Uuid],
    removed: &[Uuid],
) -> Result<(), ApiError> {
    type Path = (Uuid, Uuid, Uuid, Option<Uuid>, serde_json::Value);
    // A route can be created while a different group of the same hop is
    // changing. Serialize on that node before discovering dependent routes.
    let touched: BTreeSet<_> = touched.iter().copied().collect();
    for chunk in touched.iter().copied().collect::<Vec<_>>().chunks(400) {
        bump_node_versions(txn, chunk).await?;
    }
    let mut affected = BTreeSet::new();
    let mut unpinned = Vec::new();
    let mut tunnels = Vec::new();
    let mut ingress_groups = BTreeSet::new();
    let paths: Vec<Path> = route::Entity::find()
        .select_only()
        .columns([
            route::Column::Id,
            route::Column::WorkspaceId,
            route::Column::IngressGroupId,
            route::Column::PinnedIngressNodeId,
            route::Column::HopsJson,
        ])
        .into_tuple()
        .all(txn)
        .await?;
    let removed_ids: BTreeSet<_> = removed.iter().copied().collect();
    for (id, workspace, ingress_group, pinned, raw_hops) in paths {
        if ingress_group == group && pinned.is_some_and(|id| removed_ids.contains(&id)) {
            // A withdrawn peer agreement is a tombstone, not a live pin.
            if peer::paired_hops(&raw_hops)
                && let Some(row) = route::Entity::find_by_id(id).one(txn).await?
                && peer::withdrawn(&row)
            {
                continue;
            }
            let mut error = crate::services::quota::conflict(
                "reassign the pinned ingress before removing this member",
            );
            error.params.insert("route_id".into(), id.to_string());
            return Err(error);
        }
        if !removed.is_empty()
            && ingress_group == group
            && pinned.is_none()
            && !peer::paired_hops(&raw_hops)
        {
            unpinned.push((id, workspace));
        }
        let Some(hops) = raw_hops.as_array().filter(|h| !h.is_empty()) else {
            continue;
        };
        let ids: Vec<_> = hops
            .iter()
            .filter_map(|hop| Uuid::parse_str(hop.get("node_id")?.as_str()?).ok())
            .collect();
        if ingress_group != group && !ids.iter().any(|id| touched.contains(id)) {
            continue;
        }
        tunnels.push(id);
        if let Some(id) = pinned {
            affected.insert(id);
        } else {
            ingress_groups.insert(ingress_group);
        }
        affected.extend(ids);
    }
    for groups in ingress_groups.into_iter().collect::<Vec<_>>().chunks(400) {
        let members: Vec<Uuid> = node_group_member::Entity::find()
            .select_only()
            .column(node_group_member::Column::NodeId)
            .filter(node_group_member::Column::GroupId.is_in(groups.iter().copied()))
            .into_tuple()
            .all(txn)
            .await?;
        affected.extend(members);
    }
    for chunk in affected
        .difference(&touched)
        .copied()
        .collect::<Vec<_>>()
        .chunks(400)
    {
        bump_node_versions(txn, chunk).await?;
    }
    ensure_billable(txn, &tunnels).await?;
    record_removed_ingresses(txn, &unpinned, removed).await
}
