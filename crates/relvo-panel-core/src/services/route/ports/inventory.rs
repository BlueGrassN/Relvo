//! Read a consistent allocation preview without acquiring allocation locks.
use std::net::IpAddr;

use sea_orm::{
    ColumnTrait, DbBackend, EntityTrait, IsolationLevel, QueryFilter, TransactionOptions,
    TransactionTrait,
};
use uuid::Uuid;

use super::{
    IngressPorts, IngressScope, Intervals, WILDCARD_IP, automatic_ports, intersect, occupied_ports,
};
use crate::{
    dto::{NodeGroupPortsQuery, NodeGroupPortsResponse, PortInterval},
    entity::{node, node_group, node_group_member},
    error::ApiError,
    hub::snapshot_map::node_forces_suspended,
    services::{
        node::NodeService,
        quota::{map_db, not_found, validation},
    },
};

fn ranges(spans: Intervals) -> Vec<PortInterval> {
    spans
        .into_iter()
        .map(|(start, end)| PortInterval { start, end })
        .collect()
}

pub(crate) async fn group_ports(
    service: &NodeService,
    group_id: Uuid,
    query: NodeGroupPortsQuery,
) -> Result<NodeGroupPortsResponse, ApiError> {
    let listen_ip = query
        .listen_ip
        .as_deref()
        .unwrap_or(WILDCARD_IP)
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| validation("listen_ip", "invalid IP address"))?
        .to_canonical()
        .to_string();
    let tx = service
        .db
        .begin_with_options(TransactionOptions {
            isolation_level: (service.db.get_database_backend() == DbBackend::Postgres)
                .then_some(IsolationLevel::RepeatableRead),
            ..Default::default()
        })
        .await
        .map_err(map_db)?;
    let group = node_group::Entity::find_by_id(group_id)
        .one(&tx)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("node_group", group_id))?;
    if !matches!(group.role.as_str(), "ingress" | "hybrid") {
        return Err(validation("id", "group is not an ingress group"));
    }
    // The write path reserves the same block on *all* members, including
    // standbys and temporarily disconnected or drained nodes.
    let nodes = node::Entity::find()
        .inner_join(node_group_member::Entity)
        .filter(node_group_member::Column::GroupId.eq(group_id))
        .all(&tx)
        .await
        .map_err(map_db)?;
    let members = u32::try_from(nodes.len()).map_err(|_| ApiError::internal("too many members"))?;
    let (mut maintenance, mut offline) = (0, 0);
    for n in &nodes {
        match service.observed_status(n.id, &n.origin, &n.status) {
            "online" => {}
            "offline" => offline += 1,
            state if node_forces_suspended(state) => maintenance += 1,
            _ => return Err(ApiError::internal("unknown node status")),
        }
    }
    let mut ports = IngressPorts::from_nodes(&nodes)?;
    let occupied = if nodes.is_empty() {
        ports.pool.clear();
        Vec::new()
    } else {
        let existing = super::lookup::inventory(&tx).await?;
        let scope = IngressScope::from_candidates(group_id, None, &nodes);
        if existing
            .iter()
            .filter_map(|row| row.dedicated_node)
            .any(|id| scope.overlaps(&IngressScope::Pinned(id)))
        {
            ports.pool.clone()
        } else {
            occupied_ports(&existing, None, &scope, &listen_ip, query.protocol)
        }
    };
    tx.commit().await.map_err(map_db)?;
    let available = ports.free(&occupied);
    Ok(NodeGroupPortsResponse {
        group_id,
        protocol: query.protocol,
        listen_ip,
        members,
        maintenance,
        offline,
        reserved: ranges(intersect(&ports.pool, &ports.reserved)),
        occupied: ranges(intersect(&ports.pool, &occupied)),
        pool: ranges(ports.pool),
        automatic: ranges(automatic_ports(&available)),
        available: ranges(available),
    })
}
