//! A return socket goes from one local exit to the public, pinned ingress.
//! Only its registered listener can be used. No user-supplied dial address.
use super::{endpoint, model::RouteInput};
use crate::dto::enums::NodeOrigin;
use crate::dto::{
    enums::{MatcherType, Protocol, TunnelDirection},
    route_parts::HopDto,
};
use crate::entity::node;
use crate::error::ApiError;
use crate::services::quota::validation;
use crate::state::AssignedStreams;
use uuid::Uuid;

fn local_exit(hop: &HopDto, entry: Uuid) -> bool {
    hop.hop_index == 0
        && hop.node_id != entry
        && !hop.node_id.is_nil()
        && hop.origin == NodeOrigin::Local
        && hop.grant_id.is_none()
        && hop.proof.is_none()
        && hop.tunnel_credential.is_none()
        && (hop.scheme == "tls" || AssignedStreams::valid_name(&hop.scheme))
        && hop.via_endpoint.is_empty()
        && hop.pinned_spki_sha256.is_empty()
}

pub(super) fn shape(input: &RouteInput) -> Result<(), ApiError> {
    let valid = matches!((input.pinned_ingress_node_id,input.hops.as_slice()),
        (Some(entry),[hop]) if local_exit(hop,entry))
        && input.matcher_type == MatcherType::Port
        && input.targets.len() == 1
        && matches!(input.protocol, Protocol::Tcp | Protocol::Udp);
    if !valid {
        return Err(validation(
            "direction",
            "reverse requires one pinned public ingress, a different local certificate-bound exit and a single TCP or UDP target",
        ));
    }
    Ok(())
}

pub(super) fn bind(
    input: &mut RouteInput,
    nodes: &[node::Model],
    streams: AssignedStreams,
) -> Result<(), ApiError> {
    if input.direction != TunnelDirection::Reverse {
        return Ok(());
    }
    let ([entry], [hop]) = (nodes, input.hops.as_mut_slice()) else {
        return Err(validation("direction", "one eligible ingress required"));
    };
    let target = if hop.scheme == "tls" {
        endpoint::registered_tls_endpoint(entry)?
    } else {
        registered(&entry.tunnel_endpoint, &hop.scheme, streams)
            .ok_or_else(|| validation("hops.endpoint", "missing registered ingress listener"))?
    };
    let name = relvo_crypto::ca::node_dns_name(*entry.id.as_bytes());
    if input.pinned_ingress_node_id != Some(entry.id)
        || (!hop.endpoint.is_empty() && hop.endpoint != target)
        || (!hop.server_name.is_empty() && hop.server_name != name)
    {
        return Err(validation(
            "hops.endpoint",
            "reverse requires the registered ingress address and identity",
        ));
    }
    hop.endpoint = target;
    hop.server_name = name;
    Ok(())
}

fn registered(value: &serde_json::Value, scheme: &str, streams: AssignedStreams) -> Option<String> {
    if scheme == "tls" {
        endpoint::tls_address(value)
    } else if streams.supports_reverse(scheme) {
        streams.listener(value, scheme)
    } else {
        None
    }
}

/// Check a persisted native return path against both enrolled nodes and the
/// current registered ingress address. A stale or substituted identity fails.
#[must_use]
pub fn matches_native_reverse(entry: &node::Model, exit: &node::Model, hops: &[HopDto]) -> bool {
    matches!(hops, [hop] if hop.node_id == exit.id && hop.selection.is_none())
        && super::streams::eligible(entry)
        && super::streams::eligible(exit)
        && matches(
            entry.id,
            &entry.tunnel_endpoint,
            hops,
            AssignedStreams::default(),
        )
}

pub(crate) fn matches(
    entry: Uuid,
    value: &serde_json::Value,
    hops: &[HopDto],
    streams: AssignedStreams,
) -> bool {
    let [hop] = hops else { return false };
    local_exit(hop, entry)
        && registered(value, &hop.scheme, streams).is_some_and(|target| target == hop.endpoint)
        && hop.server_name == relvo_crypto::ca::node_dns_name(*entry.as_bytes())
}
