//! A return socket goes from one local exit to the public, pinned ingress.
//! Only its registered TLS endpoint can be used. No user-supplied dial address.
use super::{endpoint, model::RouteInput, streams};
use crate::dto::{
    enums::{MatcherType, Protocol, TunnelDirection},
    route_parts::HopDto,
};
use crate::entity::node;
use crate::error::ApiError;
use crate::services::quota::validation;
use uuid::Uuid;

fn local_exit(hop: &HopDto, entry: Uuid) -> bool {
    hop.hop_index == 0
        && hop.node_id != entry
        && streams::valid_udp_hop(hop)
        && hop.scheme == "tls"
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
            "reverse requires one pinned public ingress, a different local TLS exit and a single TCP or UDP target",
        ));
    }
    Ok(())
}

pub(super) fn bind(input: &mut RouteInput, nodes: &[node::Model]) -> Result<(), ApiError> {
    if input.direction != TunnelDirection::Reverse {
        return Ok(());
    }
    let ([entry], [hop]) = (nodes, input.hops.as_mut_slice()) else {
        return Err(validation("direction", "one eligible ingress required"));
    };
    let target = endpoint::registered_tls_endpoint(entry)?;
    let name = relvo_crypto::ca::node_dns_name(*entry.id.as_bytes());
    if input.pinned_ingress_node_id != Some(entry.id)
        || (!hop.endpoint.is_empty() && hop.endpoint != target)
        || (!hop.server_name.is_empty() && hop.server_name != name)
    {
        return Err(validation(
            "hops.endpoint",
            "reverse requires the registered ingress TLS address and identity",
        ));
    }
    hop.endpoint = target;
    hop.server_name = name;
    Ok(())
}

pub(crate) fn matches(entry: Uuid, value: &serde_json::Value, hops: &[HopDto]) -> bool {
    let [hop] = hops else { return false };
    local_exit(hop, entry)
        && endpoint::tls_address(value).is_some_and(|target| target == hop.endpoint)
        && hop.server_name == relvo_crypto::ca::node_dns_name(*entry.as_bytes())
}
