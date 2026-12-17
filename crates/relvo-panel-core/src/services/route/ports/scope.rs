//! A listener occupies the pinned ingress or every current member of its
//! ingress group. Unknown placement must never imply that a port is free.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use super::{ip_overlap, load_listeners, proto_overlap};
use crate::{
    entity::{node, node_group_member},
    error::ApiError,
    services::quota::{conflict, map_db},
};

#[derive(Debug, Clone)]
pub enum IngressScope {
    Pinned(Uuid),
    Group { id: Uuid, nodes: Arc<HashSet<Uuid>> },
}

impl IngressScope {
    pub(in crate::services::route) fn from_candidates(
        group: Uuid,
        pinned: Option<Uuid>,
        nodes: &[node::Model],
    ) -> Self {
        match pinned {
            Some(id) => Self::Pinned(id),
            None => Self::Group {
                id: group,
                nodes: Arc::new(nodes.iter().map(|n| n.id).collect()),
            },
        }
    }

    pub(super) fn overlaps(&self, other: &Self) -> bool {
        use IngressScope::{Group, Pinned};
        match (self, other) {
            (Pinned(a), Pinned(b)) => a == b,
            (Group { nodes, .. }, Pinned(id)) | (Pinned(id), Group { nodes, .. }) => {
                nodes.is_empty() || nodes.contains(id)
            }
            (
                Group { id: a, nodes: left },
                Group {
                    id: b,
                    nodes: right,
                },
            ) => a == b || left.is_empty() || right.is_empty() || !left.is_disjoint(right),
        }
    }

    fn follows(&self, group_id: Uuid) -> bool {
        matches!(self, Self::Group { id, .. } if *id == group_id)
    }
}

/// Read-only estimate for previews. The write path rechecks using locked candidates.
pub async fn ingress_scope<C: ConnectionTrait>(
    conn: &C,
    group: Option<Uuid>,
    pinned: Option<Uuid>,
) -> Result<IngressScope, ApiError> {
    if let Some(id) = pinned {
        return Ok(IngressScope::Pinned(id));
    }
    let nodes = match group {
        None => HashSet::new(),
        Some(id) => node_group_member::Entity::find()
            .select_only()
            .column(node_group_member::Column::NodeId)
            .filter(node_group_member::Column::GroupId.eq(id))
            .into_tuple::<Uuid>()
            .all(conn)
            .await
            .map_err(map_db)?
            .into_iter()
            .collect(),
    };
    Ok(IngressScope::Group {
        id: group.unwrap_or_default(),
        nodes: Arc::new(nodes),
    })
}

/// Share one membership set per group across the snapshot.
pub(super) async fn group_nodes<C: ConnectionTrait>(
    conn: &C,
) -> Result<HashMap<Uuid, Arc<HashSet<Uuid>>>, ApiError> {
    let members = node_group_member::Entity::find()
        .select_only()
        .columns([
            node_group_member::Column::GroupId,
            node_group_member::Column::NodeId,
        ])
        .into_tuple::<(Uuid, Uuid)>()
        .all(conn)
        .await
        .map_err(map_db)?;
    let mut groups = HashMap::<Uuid, HashSet<Uuid>>::new();
    for (group, node) in members {
        groups.entry(group).or_default().insert(node);
    }
    Ok(groups
        .into_iter()
        .map(|(id, nodes)| (id, Arc::new(nodes)))
        .collect())
}

/// Check the proposed membership inside the transaction, before version bumps.
/// A group change moves only unpinned rules. Two such rules within this group
/// already shared the same placement, so only compare against other placements.
pub(crate) async fn check_membership<C: ConnectionTrait>(
    conn: &C,
    group: Uuid,
    joining: &[node::Model],
) -> Result<(), ApiError> {
    let listeners = load_listeners(conn).await?;
    let (mut moved, mut others): (Vec<_>, Vec<_>) = listeners
        .iter()
        .filter(|r| r.start != 0)
        .partition(|r| r.scope.follows(group));
    let Some(first) = moved.first() else {
        return Ok(());
    };
    // The caller has locked the proposed nodes. Use exactly the same
    // ordinary and managed port restrictions as create and edit, including
    // ports retained for the rollback of an unconfirmed change.
    let available = super::IngressPorts::from_nodes(joining)?;
    for rule in &moved {
        if let Some(reason) = available.restriction(rule.start, rule.end) {
            let mut error = conflict(reason.message());
            error.params.insert("route_id".into(), rule.id.to_string());
            return Err(error);
        }
    }
    others.retain(|other| first.scope.overlaps(&other.scope));
    others.sort_unstable_by_key(|r| r.start);
    moved.sort_unstable_by_key(|r| r.start);
    let mut pos = 0;
    for rule in moved {
        while pos < others.len() && others[pos].end < rule.start {
            pos += 1;
        }
        for other in &others[pos..] {
            if other.start > rule.end {
                break;
            }
            if other.end >= rule.start
                && proto_overlap(rule.protocol, other.protocol)
                && ip_overlap(&rule.listen_ip, &other.listen_ip)
                && !other.shares(
                    &rule.listen_ip,
                    rule.shared_sni.as_deref().map(|s| (rule.workspace_id, s)),
                )
            {
                return Err(conflict(
                    "group membership would cause a listen port conflict",
                ));
            }
        }
    }
    Ok(())
}
