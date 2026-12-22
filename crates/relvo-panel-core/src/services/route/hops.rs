//! Eligibility checks and persisted hop JSON conversion (secrets stay in `hops_json` only).

use super::{Capabilities, endpoint::node_groups, model::RouteInput, streams};
use crate::{
    entity::node,
    error::ApiError,
    services::quota::{map_db, not_found, validation},
};
use sea_orm::{ConnectionTrait, EntityTrait};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::dto::enums::{NodeOrigin, Protocol};
use crate::dto::route_parts::HopDto;
/// Internal persisted hop (secrets included; lives only in `hops_json`).
#[derive(Serialize)]
struct PersistedHop {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection: Option<Value>,
    pub hop_index: u32,
    pub node_id: Uuid,
    pub scheme: String,
    pub endpoint: String,
    pub via_endpoint: String,
    pub server_name: String,
    pub pinned_spki_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_credential: Option<String>,
    pub origin: NodeOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

/// A stored hop must be representable in a signed assignment even when its
/// node is temporarily offline. The installed extensions are checked on write.
pub(super) fn require_assignable(hops: &[HopDto]) -> Result<(), ApiError> {
    for (index, hop) in hops.iter().enumerate() {
        if !streams::native_scheme(hop) && !crate::state::AssignedStreams::valid_name(&hop.scheme) {
            return Err(validation("hops.scheme", "unsupported managed transport"));
        }
        if hop.selection.is_some() && hop.group_id().is_none() {
            return Err(validation("hops.selection", "invalid placement reference"));
        }
        if hop.node_id.is_nil() {
            return Err(validation(
                "hops.node_id",
                "each managed hop requires a node",
            ));
        }
        if u32::try_from(index) != Ok(hop.hop_index) {
            return Err(validation(
                "hops.hop_index",
                "hop indices must follow list order from zero",
            ));
        }
    }
    Ok(())
}

pub(super) fn hops_to_value(hops: &[HopDto]) -> Result<Value, ApiError> {
    require_assignable(hops)?;
    let persisted: Vec<PersistedHop> = hops
        .iter()
        .map(|h| PersistedHop {
            selection: h.selection.clone(),
            hop_index: h.hop_index,
            node_id: h.node_id,
            scheme: h.scheme.clone(),
            endpoint: h.endpoint.clone(),
            via_endpoint: h.via_endpoint.clone(),
            server_name: h.server_name.clone(),
            pinned_spki_sha256: h.pinned_spki_sha256.clone(),
            tunnel_credential: h.tunnel_credential.as_ref().map(|s| s.expose().to_owned()),
            origin: h.origin,
            grant_id: h.grant_id,
            proof: h.proof.as_ref().map(|s| s.expose().to_owned()),
        })
        .collect();
    serde_json::to_value(persisted)
        .map_err(|_| ApiError::internal("could not serialize route hops"))
}

pub(crate) fn hops_from_value(value: &Value) -> Result<Vec<HopDto>, ApiError> {
    let hops = Vec::<HopDto>::deserialize(value)
        .map_err(|_| validation("hops", "invalid persisted hop list"))?;
    require_assignable(&hops)?;
    for hop in &hops {
        if super::scalars::explicit_websocket(hop) {
            super::scalars::validate_websocket(hop)?;
        }
    }
    Ok(hops)
}

/// Hop node existence + group-role checks; derives egress groups
/// (groups of the last hop with role `egress|hybrid`).
pub(super) async fn hop_egress_groups<C: ConnectionTrait>(
    conn: &C,
    input: &RouteInput,
    capabilities: &Capabilities,
) -> Result<Vec<Uuid>, ApiError> {
    // Hop node existence + group roles; derive egress groups.
    let mut egress_group_ids: Vec<Uuid> = Vec::new();
    let hop_count = input.hops.len();
    let planned = streams::planned(input, capabilities.streams);
    for (idx, hop) in input.hops.iter().enumerate() {
        let node = node::Entity::find_by_id(hop.node_id)
            .one(conn)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("node", hop.node_id))?;
        if (planned
            || input.protocol == Protocol::Udp
            || input.direction == crate::dto::enums::TunnelDirection::Reverse)
            && !streams::eligible(&node)
        {
            return Err(validation(
                "hops.node_id",
                "signed paths require an enrolled local hop",
            ));
        }
        if capabilities.streams.supports(&hop.scheme)
            && input.direction != crate::dto::enums::TunnelDirection::Reverse
        {
            let listener = capabilities
                .streams
                .listener(&node.tunnel_endpoint, &hop.scheme);
            if !streams::eligible(&node) || !streams::valid_hop(hop, listener.as_deref()) {
                return Err(validation(
                    "hops.endpoint",
                    "invalid assigned listener or node identity",
                ));
            }
        }
        let groups = node_groups(conn, hop.node_id).await?;
        if groups.is_empty() {
            return Err(validation("hops.node_id", "hop node belongs to no group"));
        }
        let roles: Vec<&str> = groups.iter().map(|(_, r)| r.as_str()).collect();
        let is_last = idx + 1 == hop_count;
        if is_last && hop_count > 0 {
            if !roles.iter().any(|r| matches!(*r, "egress" | "hybrid")) {
                return Err(validation("hops.node_id", "last hop is not an egress node"));
            }
        } else if !roles
            .iter()
            .any(|r| matches!(*r, "relay" | "egress" | "hybrid"))
        {
            return Err(validation(
                "hops.node_id",
                "hop node is not a relay/egress node",
            ));
        }
        if is_last {
            if let Some(group) = hop.group_id() {
                if !groups
                    .iter()
                    .any(|(id, role)| *id == group && matches!(role.as_str(), "egress" | "hybrid"))
                {
                    return Err(validation("hops", "invalid egress group reference"));
                }
                return Ok(vec![group]);
            }
            egress_group_ids = groups
                .into_iter()
                .filter(|(_, role)| matches!(role.as_str(), "egress" | "hybrid"))
                .map(|(id, _)| id)
                .collect();
        }
    }
    Ok(egress_group_ids)
}
