//! Two local, mutually exclusive exits. Both persist in the participant
//! list so route edits, withdrawals and status reports cover both nodes.
//! Only one edge is projected to each recipient. In particular the exits
//! cannot dial each other, and neither has relay rights.
use super::model::RouteInput;
use crate::{
    dto::enums::{MatcherType, NodeOrigin, Protocol, TunnelDirection},
    entity::{node, node_group, node_group_member},
    error::ApiError,
    services::quota::validation,
};
use relvo_proto::weighted::WeightedTls;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

pub(crate) const SCHEME: &str = "weighted_tls";

pub(crate) fn requested(input: &RouteInput) -> bool {
    input.hops.iter().any(|h| h.scheme == SCHEME)
}

fn invalid() -> ApiError {
    validation(
        "hops",
        "weighted_tls requires two distinct registered local TLS exits in the same egress group with positive, non-backup weights",
    )
}

async fn member<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    private: bool,
) -> Result<(Uuid, u32), ApiError> {
    let groups = node_group_member::Entity::find()
        .find_also_related(node_group::Entity)
        .filter(node_group_member::Column::NodeId.eq(id))
        .filter(node_group::Column::Role.is_in(["egress", "hybrid"]))
        .all(db)
        .await?;
    let [(member, Some(group))] = groups.as_slice() else {
        return Err(invalid());
    };
    if member.is_backup || member.weight <= 0 || (private && !group.allow_private_targets) {
        return Err(invalid());
    }
    Ok((
        group.id,
        u32::try_from(member.weight).map_err(|_| invalid())?,
    ))
}

/// Called at both write time and projection time. Eligibility, identity,
/// group authority and weights are never supplied by the requesting tenant.
pub(crate) async fn authorize<C: ConnectionTrait>(
    db: &C,
    input: &mut RouteInput,
    enabled: bool,
) -> Result<WeightedTls, ApiError> {
    let [a, b] = &mut input.hops[..] else {
        return Err(invalid());
    };
    if !enabled
        || input.protocol != Protocol::Tcp
        || input.direction != TunnelDirection::Forward
        || input.matcher_type != MatcherType::Port
        || input.targets.len() != 1
        || input.egress_bind_ip_override.is_some()
        || a.node_id == b.node_id
        || a.hop_index != 0
        || b.hop_index != 1
    {
        return Err(invalid());
    }
    for hop in [&mut *a, &mut *b] {
        if hop.scheme != SCHEME
            || hop.origin != NodeOrigin::Local
            || hop.node_id.is_nil()
            || !hop.via_endpoint.is_empty()
            || !hop.pinned_spki_sha256.is_empty()
            || hop.tunnel_credential.is_some()
            || hop.grant_id.is_some()
            || hop.proof.is_some()
        {
            return Err(invalid());
        }
        let node = node::Entity::find_by_id(hop.node_id)
            .one(db)
            .await?
            .ok_or_else(invalid)?;
        let expected = super::registered_tls_endpoint(&node)?;
        let name = relvo_crypto::ca::node_dns_name(*hop.node_id.as_bytes());
        if (!hop.endpoint.is_empty() && hop.endpoint != expected)
            || (!hop.server_name.is_empty() && hop.server_name != name)
            || node.expires_at.is_some_and(|t| t <= chrono::Utc::now())
        {
            return Err(invalid());
        }
        hop.endpoint = expected;
        hop.server_name = name;
    }
    let private = input.targets[0].allow_private_lan;
    let (first, primary_weight) = member(db, a.node_id, private).await?;
    let (second, alternate_weight) = member(db, b.node_id, private).await?;
    if first != second || a.endpoint == b.endpoint {
        return Err(invalid());
    }
    Ok(WeightedTls {
        primary_weight,
        alternate_weight,
        alternate_node_id: b.node_id.to_string(),
        alternate_endpoint: b.endpoint.clone(),
        alternate_server_name: b.server_name.clone(),
    })
}
