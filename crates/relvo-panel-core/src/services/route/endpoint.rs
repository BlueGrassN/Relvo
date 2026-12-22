//! Endpoint / hostname / CIDR helpers for route validation.

use std::net::IpAddr;
use std::str::FromStr;

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::entity::{node, node_group, node_group_member};
use crate::error::ApiError;
use crate::services::quota::{map_db, validation};

pub(crate) fn valid_hostname(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

pub(crate) fn valid_endpoint(endpoint: &str) -> bool {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() || endpoint.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    !host.is_empty() && port.parse::<u32>().is_ok_and(|p| (1..=65_535).contains(&p))
}

/// A bare address in the UI denotes just that host. The agent expects
/// network notation, even for a single trusted proxy or source address.
pub(super) fn normalize_cidrs(values: &mut [String], field: &str) -> Result<(), ApiError> {
    for value in values {
        let entry = value.trim();
        let net = ipnet::IpNet::from_str(entry)
            .or_else(|_| entry.parse::<IpAddr>().map(ipnet::IpNet::from))
            .map_err(|_| validation(field, "invalid CIDR"))?;
        *value = net.to_string();
    }
    Ok(())
}

pub(super) async fn node_groups<C: ConnectionTrait>(
    conn: &C,
    node_id: Uuid,
) -> Result<Vec<(Uuid, String)>, ApiError> {
    let members = node_group_member::Entity::find()
        .filter(node_group_member::Column::NodeId.eq(node_id))
        .all(conn)
        .await
        .map_err(map_db)?;
    if members.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = members.iter().map(|m| m.group_id).collect();
    let groups = node_group::Entity::find()
        .filter(node_group::Column::Id.is_in(ids))
        .all(conn)
        .await
        .map_err(map_db)?;
    Ok(groups.into_iter().map(|g| (g.id, g.role)).collect())
}

/// Resolve the same registered listener for pinned and group ingress.
pub(crate) fn ingress_endpoint_of(model: &node::Model) -> Option<String> {
    tls_address(&model.tunnel_endpoint)
}

/// A local node's explicit TLS listener. Do not infer a port from the
/// route, a public address or an unrelated transport listener.
pub fn registered_tls_endpoint(model: &node::Model) -> Result<String, ApiError> {
    let missing = || {
        validation(
            "node.tunnel_endpoint",
            "no eligible registered TLS listener",
        )
    };
    if !super::streams::eligible(model) {
        return Err(missing());
    }
    ingress_endpoint_of(model).ok_or_else(missing)
}

/// A WSS listener must be explicitly advertised, even on a dual-stack
/// node. A managed TLS listener never implies a second transport.
pub fn registered_wss_endpoint(model: &node::Model) -> Result<String, ApiError> {
    if super::streams::eligible(model)
        && let Some(endpoint) =
            crate::services::node::validate::websocket_address(&model.tunnel_endpoint)
    {
        return Ok(endpoint);
    }
    Err(validation(
        "node.tunnel_endpoint",
        "no eligible registered WSS listener",
    ))
}

pub(crate) fn tls_address(value: &serde_json::Value) -> Option<String> {
    if crate::services::node::managed::requested(value) {
        return crate::services::node::managed::published(value);
    }
    crate::services::node::validate::manual_address(value)
}
