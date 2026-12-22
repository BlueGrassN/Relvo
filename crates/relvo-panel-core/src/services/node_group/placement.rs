//! Adding a receiver can change a live route without editing its row.
//! Validate in the membership transaction before any placement is published.
use std::collections::HashSet;

use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use crate::{
    entity::{node_group_member, route},
    error::ApiError,
    services::{
        quota::conflict,
        route::{peer, view::input_from_model},
    },
    state::AssignedStreams,
};

pub(super) type Path = (Uuid, Uuid, Uuid, Option<Uuid>, serde_json::Value);

async fn members(txn: &DatabaseTransaction, group: Uuid) -> Result<HashSet<Uuid>, ApiError> {
    Ok(node_group_member::Entity::find()
        .select_only()
        .column(node_group_member::Column::NodeId)
        .filter(node_group_member::Column::GroupId.eq(group))
        .into_tuple::<Uuid>()
        .all(txn)
        .await?
        .into_iter()
        .collect())
}

async fn check_reserved(
    txn: &DatabaseTransaction,
    paths: &[Path],
    candidates: &HashSet<Uuid>,
) -> Result<(), ApiError> {
    let external: Vec<_> = paths
        .iter()
        .filter_map(|p| peer::paired_hops(&p.4).then_some(p.0))
        .collect();
    for batch in external.chunks(400) {
        for row in route::Entity::find()
            .filter(route::Column::Id.is_in(batch.iter().copied()))
            .all(txn)
            .await?
        {
            if peer::dedicated_node(&row)?.is_some_and(|id| candidates.contains(&id)) {
                return Err(conflict("choose a node without an active peer agreement"));
            }
        }
    }
    Ok(())
}

pub(super) async fn check(
    txn: &DatabaseTransaction,
    group: Uuid,
    paths: &[Path],
    streams: AssignedStreams,
) -> Result<(), ApiError> {
    let mut follows = false;
    let mut tunnels = Vec::new();
    for (id, _, ingress, pin, hops) in paths {
        if peer::paired_hops(hops) {
            continue;
        }
        let incoming = *ingress == group && pin.is_none();
        let Some(edges) = hops.as_array().filter(|v| !v.is_empty()) else {
            follows |= incoming;
            continue;
        };
        let outgoing = edges.iter().any(|h| {
            h["selection"]["group_id"]
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                == Some(group)
        });
        if incoming || outgoing {
            tunnels.push(*id);
        }
    }
    if !follows && tunnels.is_empty() {
        return Ok(());
    }
    let candidates = members(txn, group).await?;
    if candidates.is_empty() {
        return Ok(());
    }
    check_reserved(txn, paths, &candidates).await?;
    for batch in tunnels.chunks(400) {
        for row in route::Entity::find()
            .filter(route::Column::Id.is_in(batch.iter().copied()))
            .all(txn)
            .await?
        {
            check_edges(txn, group, &row, streams).await?;
        }
    }
    Ok(())
}

async fn check_edges(
    txn: &DatabaseTransaction,
    group: Uuid,
    row: &route::Model,
    streams: AssignedStreams,
) -> Result<(), ApiError> {
    let input = input_from_model(row)?;
    if input.hops.iter().any(|h| h.group_id() == Some(group)) {
        let policy = streams
            .policy_for(&input)
            .ok_or_else(|| conflict("path selection is unavailable"))?;
        policy.check_members(txn, &input, group).await?;
    }
    let mut seen = match row.pinned_ingress_node_id {
        Some(node) => HashSet::from([node]),
        None => members(txn, row.ingress_group_id).await?,
    };
    for hop in &input.hops {
        let disjoint = if let Some(id) = hop.group_id() {
            members(txn, id)
                .await?
                .into_iter()
                .all(|node| seen.insert(node))
        } else {
            seen.insert(hop.node_id)
        };
        if !disjoint {
            let mut error = conflict("a node cannot appear at two positions on one route");
            error.params.insert("route_id".into(), row.id.to_string());
            return Err(error);
        }
    }
    Ok(())
}

/// An explicitly referenced group is part of the route. Retyping it cannot
/// silently turn an ingress into a receiver or an exit into a relay.
pub(super) async fn check_role(
    txn: &DatabaseTransaction,
    group: Uuid,
    role: &str,
) -> Result<(), ApiError> {
    let rows = route::Entity::find()
        .select_only()
        .columns([
            route::Column::Id,
            route::Column::IngressGroupId,
            route::Column::HopsJson,
        ])
        .into_tuple::<(Uuid, Uuid, serde_json::Value)>()
        .all(txn)
        .await?;
    for (id, ingress, value) in rows {
        let incompatible = ingress == group && !matches!(role, "ingress" | "hybrid");
        let invalid_receiver = value.as_array().is_some_and(|hops| {
            hops.iter().enumerate().any(|(i, hop)| {
                hop["selection"]["group_id"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    == Some(group)
                    && !matches!(role, "egress" | "hybrid")
                    && (i + 1 == hops.len() || role != "relay")
            })
        });
        if incompatible || invalid_receiver {
            let mut error = conflict("role conflicts with a route using this group");
            error.params.insert("route_id".into(), id.to_string());
            return Err(error);
        }
    }
    Ok(())
}
