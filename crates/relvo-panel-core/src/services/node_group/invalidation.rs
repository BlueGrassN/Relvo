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
    billing::{
        meta::ensure_billable_at,
        retirement::{record_removed_hops, record_removed_ingresses},
    },
    node::bump_node_versions,
    route::{
        actions::{retain_status_rows, sync_direct},
        helpers::affected_nodes,
        peer,
        view::input_from_model,
    },
};
use crate::traits::PanelEvent;

impl NodeGroupService {
    /// Send a topology-free resync hint. This bus also feeds the web SSE:
    /// never publish predecessor lists, hop credentials or cross-tenant IDs.
    pub async fn finish_change(&self) {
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
    admission: Option<crate::state::AssignedStreams>,
) -> Result<chrono::DateTime<Utc>, ApiError> {
    // A route can be created while a different group of the same hop is
    // changing. Serialize on that node before discovering dependent routes.
    let touched: BTreeSet<_> = touched.iter().copied().collect();
    for chunk in touched.iter().copied().collect::<Vec<_>>().chunks(400) {
        bump_node_versions(txn, chunk).await?;
    }
    let mut affected = BTreeSet::new();
    let mut unpinned = Vec::new();
    let mut tunnels = Vec::new();
    let mut direct = Vec::new();
    let mut floating = Vec::new();
    let mut ingress_groups = BTreeSet::new();
    let paths = topology(txn).await?;
    if let Some(streams) = admission {
        super::placement::check(txn, group, &paths, streams).await?;
    }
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
            if ingress_group == group {
                direct.push(id);
                if pinned.is_none() {
                    floating.push(id);
                }
            }
            continue;
        };
        let ids: Vec<_> = hops
            .iter()
            .filter_map(|hop| Uuid::parse_str(hop.get("node_id")?.as_str()?).ok())
            .collect();
        let references = hops
            .iter()
            .filter_map(|h| h.get("selection"))
            .map(|s| {
                s.get("group_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|id| id.parse::<Uuid>().ok())
            })
            .collect::<Vec<_>>();
        if ingress_group != group
            && !ids.iter().any(|id| touched.contains(id))
            && !references.contains(&Some(group))
        {
            continue;
        }
        tunnels.push(id);
        if !references.is_empty()
            || (ingress_group == group && pinned.is_none() && !peer::paired_hops(&raw_hops))
        {
            refresh_references(txn, id, &mut affected).await?;
            continue;
        }
        if let Some(id) = pinned {
            affected.insert(id);
        } else {
            ingress_groups.insert(ingress_group);
        }
        affected.extend(ids);
    }
    bump_dependent_nodes(txn, &touched, affected, ingress_groups).await?;
    let at = Utc::now();
    if !direct.is_empty() {
        sync_direct(txn, group, &floating).await?;
        ensure_billable_at(txn, &direct, at).await?;
    }
    ensure_billable_at(txn, &tunnels, at).await?;
    record_removed_hops(txn, group, &tunnels, removed, at).await?;
    record_removed_ingresses(txn, group, &unpinned, removed, at).await?;
    Ok(at)
}

/// Resolve unpinned ingress memberships in batches. Nodes already touched
/// by the group mutation must not receive a second version increment.
async fn bump_dependent_nodes(
    txn: &DatabaseTransaction,
    touched: &BTreeSet<Uuid>,
    mut affected: BTreeSet<Uuid>,
    ingress_groups: BTreeSet<Uuid>,
) -> Result<(), ApiError> {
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
        .difference(touched)
        .copied()
        .collect::<Vec<_>>()
        .chunks(400)
    {
        bump_node_versions(txn, chunk).await?;
    }
    Ok(())
}

/// Refresh all participating receivers after a reference changes. Do not
/// rely on the first address saved when the route was created.
async fn refresh_references(
    txn: &DatabaseTransaction,
    id: Uuid,
    affected: &mut BTreeSet<Uuid>,
) -> Result<(), ApiError> {
    let Some(model) = route::Entity::find_by_id(id).one(txn).await? else {
        return Ok(());
    };
    let input = input_from_model(&model)?;
    let nodes = affected_nodes(txn, &input).await?;
    retain_status_rows(txn, id, &nodes).await?;
    affected.extend(nodes);
    Ok(())
}

async fn topology(txn: &DatabaseTransaction) -> Result<Vec<super::placement::Path>, ApiError> {
    Ok(route::Entity::find()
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
        .await?)
}
