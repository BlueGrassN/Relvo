//! Only public ingress addresses are projected on authorized route lists.
//! Node inventory, listen IPs and private endpoints stay out of this view.
use crate::entity::{node, node_group, route};
use crate::error::ApiError;
use crate::services::quota::map_db;
use ipnet::IpNet;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::Value;
use std::collections::HashMap;
use uuid::Uuid;

/// Only arrays of plain addresses are valid. Normalize host routes before
/// deduplicating so aliases of the same IP produce one row in input order.
pub(crate) fn public_addr_hosts(value: &Value) -> Result<Vec<String>, ApiError> {
    let invalid = || ApiError::internal("invalid stored public_addrs, expected string array");
    let mut hosts = Vec::new();
    for item in value.as_array().ok_or_else(invalid)? {
        let s = item.as_str().ok_or_else(invalid)?.trim();
        let host = match s.parse::<IpNet>() {
            Ok(net) if net.prefix_len() == net.max_prefix_len() => {
                net.addr().to_canonical().to_string()
            }
            _ => s.to_owned(),
        };
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

pub(crate) async fn load_groups_and_nodes(
    db: &impl sea_orm::ConnectionTrait,
    routes: &[route::Model],
) -> Result<(HashMap<Uuid, node_group::Model>, HashMap<Uuid, node::Model>), ApiError> {
    let mut group_ids: Vec<Uuid> = Vec::new();
    let mut node_ids: Vec<Uuid> = Vec::new();
    for r in routes {
        if !group_ids.contains(&r.ingress_group_id) {
            group_ids.push(r.ingress_group_id);
        }
        if let Some(n) = r.pinned_ingress_node_id
            && !node_ids.contains(&n)
        {
            node_ids.push(n);
        }
    }
    let groups = if group_ids.is_empty() {
        HashMap::new()
    } else {
        node_group::Entity::find()
            .filter(node_group::Column::Id.is_in(group_ids))
            .all(db)
            .await
            .map_err(map_db)?
            .into_iter()
            .map(|g| (g.id, g))
            .collect()
    };
    let nodes = if node_ids.is_empty() {
        HashMap::new()
    } else {
        node::Entity::find()
            .filter(node::Column::Id.is_in(node_ids))
            .all(db)
            .await
            .map_err(map_db)?
            .into_iter()
            .map(|n| (n.id, n))
            .collect()
    };
    Ok((groups, nodes))
}

pub(crate) fn public_hosts(
    r: &route::Model,
    groups: &HashMap<Uuid, node_group::Model>,
    nodes: &HashMap<Uuid, node::Model>,
) -> Result<Vec<String>, ApiError> {
    let mut hosts: Vec<String> = Vec::new();
    if let Some(group) = groups.get(&r.ingress_group_id)
        && let Some(addrs) = &group.public_addrs
    {
        hosts = public_addr_hosts(addrs)?;
    }
    if hosts.is_empty()
        && let Some(pinned) = r.pinned_ingress_node_id
        && let Some(node_row) = nodes.get(&pinned)
    {
        hosts = public_addr_hosts(&node_row.public_addrs)?;
    }
    Ok(hosts)
}

impl super::RouteService {
    /// Resolve only the public hosts for a set of already authorized listeners.
    /// Keep the same group precedence, pin fallback and normalization for callers
    /// working on a pending transaction as for the normal list.
    pub async fn public_hosts_for(
        db: &impl sea_orm::ConnectionTrait,
        rows: &[route::Model],
    ) -> Result<HashMap<Uuid, Vec<String>>, ApiError> {
        let (groups, nodes) = load_groups_and_nodes(db, rows).await?;
        rows.iter()
            .map(|row| Ok((row.id, public_hosts(row, &groups, &nodes)?)))
            .collect()
    }
}
