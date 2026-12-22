//! Admission rules shared with the transactional snapshot builder. Extension
//! hops must not inherit native fallback, alternate dial or grant semantics.
use relvo_core::{TunnelEndpoint, tunnel_server::validate_assigned_address};

use super::model::RouteInput;
use crate::{
    dto::{
        enums::{MatcherType, NodeOrigin, Protocol, TunnelDirection},
        route_parts::HopDto,
    },
    entity::node,
    error::ApiError,
    services::quota::validation,
    state::AssignedStreams,
};

pub(crate) fn extension(hop: &HopDto) -> bool {
    !native_scheme(hop)
}

pub(crate) fn eligible(node: &node::Model) -> bool {
    !node.id.is_nil()
        && node.origin == "local"
        && node.peer_grant_id.is_none()
        && matches!(node.status.as_str(), "online" | "offline")
        && relvo_crypto::ed25519::public_key_from_hex(&node.ed25519_pubkey).is_ok()
}

pub(crate) fn valid_hop(hop: &HopDto, listener: Option<&str>) -> bool {
    if hop.hop_index != 0
        || hop.origin != NodeOrigin::Local
        || hop.grant_id.is_some()
        || hop.proof.is_some()
        || hop.tunnel_credential.is_some()
        || !hop.via_endpoint.is_empty()
        || listener != Some(hop.endpoint.as_str())
        || hop
            .pinned_spki_sha256
            .bytes()
            .any(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    let target = TunnelEndpoint {
        scheme: hop.scheme.clone(),
        endpoint: hop.endpoint.clone(),
        server_name: Some(hop.server_name.clone()),
        pinned_spki_sha256: (!hop.pinned_spki_sha256.is_empty())
            .then(|| hop.pinned_spki_sha256.clone()),
        via_endpoint: None,
        auth_credential: None,
        pro_extensions: std::collections::HashMap::new(),
    };
    validate_assigned_address(&target, hop.node_id).is_ok()
}

pub(super) fn normalize(
    input: &mut RouteInput,
    streams: AssignedStreams,
) -> Result<bool, ApiError> {
    if input.direction == TunnelDirection::Forward {
        for hop in &mut input.hops {
            if hop.origin != NodeOrigin::Local || !native_scheme(hop) || hop.node_id.is_nil() {
                continue;
            }
            // The optional public SNI is independent of the inner assigned
            // identity. Without an override the edge uses the endpoint host.
            if hop.scheme == "cdn_wss" {
                continue;
            }
            // A dial address (including a NAT address) need not appear in
            // the certificate. Every enrolled node has its own DNS SAN.
            let name = relvo_crypto::ca::node_dns_name(*hop.node_id.as_bytes());
            let supplied = hop.server_name.trim();
            if supplied.is_empty() || supplied.eq_ignore_ascii_case(&name) {
                hop.server_name = name;
            } else if supplied
                .to_ascii_lowercase()
                .ends_with(".node.relvo.internal")
                || (!super::endpoint::valid_hostname(supplied)
                    && supplied.parse::<std::net::IpAddr>().is_err())
                || supplied != hop.server_name
            {
                return Err(validation(
                    "hops.server_name",
                    "use a certificate name for the selected node or leave it empty",
                ));
            }
        }
    }
    if streams.policy_for(input).is_some() || !input.hops.iter().any(extension) {
        return Ok(false);
    }
    let payload = input.protocol == Protocol::Tcp
        || (input.protocol == Protocol::Udp
            && input
                .hops
                .first()
                .is_some_and(|h| streams.supports_udp(&h.scheme)));
    if !payload
        || input.matcher_type != MatcherType::Port
        || input.hops.len() != 1
        || input.targets.len() != 1
    {
        return Err(validation(
            "hops",
            "assigned streams require one supported protocol, hop and target",
        ));
    }
    let hop = &mut input.hops[0];
    if !streams.supports(&hop.scheme) || hop.node_id.is_nil() {
        return Err(validation(
            "hops.scheme",
            "unsupported assigned stream or missing node",
        ));
    }
    if input.direction == TunnelDirection::Reverse {
        if !streams.supports_reverse(&hop.scheme) {
            return Err(validation(
                "hops.scheme",
                "transport does not support return streams",
            ));
        }
        // reverse::bind derives the public ingress identity, not the
        // private exit named in the topology.
        return Ok(true);
    }
    if hop.server_name.is_empty() {
        hop.server_name = relvo_crypto::ca::node_dns_name(*hop.node_id.as_bytes());
    }
    Ok(true)
}

pub(crate) fn native_scheme(hop: &HopDto) -> bool {
    relvo_proto::diag::native_scheme(&hop.scheme).is_some()
}

/// A panel that configures live route planning requires a usable local
/// identity at each stage, including ingress. Grant-based paths are
/// authorized independently.
pub(super) fn planned(input: &RouteInput, streams: AssignedStreams) -> bool {
    streams.path_limit.is_some()
        && !input.hops.is_empty()
        && input.direction == TunnelDirection::Forward
        && input
            .hops
            .iter()
            .all(|hop| hop.grant_id.is_none() && native_scheme(hop))
}

pub(crate) fn valid_udp_hop(hop: &HopDto) -> bool {
    native_scheme(hop)
        && !hop.node_id.is_nil()
        && hop.origin == NodeOrigin::Local
        && hop.grant_id.is_none()
        && hop.proof.is_none()
        && hop.tunnel_credential.is_none()
}

pub(super) fn udp_eligible(input: &RouteInput, limit: u8, streams: AssignedStreams) -> bool {
    // PROXY version and trust checks run for direct and tunneled routes in validate_scalars.
    input.protocol == Protocol::Udp
        && input.matcher_type == MatcherType::Port
        && input.targets.len() == 1
        && (1..=usize::from(limit)).contains(&input.hops.len())
        && input.hops.iter().enumerate().all(|(index, hop)| {
            u32::try_from(index) == Ok(hop.hop_index)
                && (valid_udp_hop(hop)
                    || (input.hops.len() == 1
                        && streams.supports_udp(&hop.scheme)
                        && hop.origin == NodeOrigin::Local
                        && !hop.node_id.is_nil()
                        && hop.grant_id.is_none()
                        && hop.tunnel_credential.is_none()
                        && hop.proof.is_none()))
                && !input.hops[..index]
                    .iter()
                    .any(|prev| prev.node_id == hop.node_id)
        })
}

/// The signed projection uses only locally enrolled and enabled
/// predecessors. A pinned route has exactly one candidate here.
pub(super) fn check_ingresses(
    input: &RouteInput,
    candidates: &[node::Model],
) -> Result<(), ApiError> {
    let mut total = 0;
    for node in candidates.iter().filter(|n| eligible(n)) {
        total += 1;
        if input.protocol == Protocol::Udp && input.hops.iter().any(|hop| hop.node_id == node.id) {
            return Err(validation(
                "hops.node_id",
                "signed UDP ingress cannot be a tunnel hop",
            ));
        }
    }
    if !(1..=relvo_proto::MAX_TUNNEL_PREDECESSORS).contains(&total) {
        return Err(validation(
            "ingress_group_id",
            "invalid number of eligible ingress nodes",
        ));
    }
    Ok(())
}
