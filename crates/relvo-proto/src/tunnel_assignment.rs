//! Shared structural checks on a *previously authenticated* per-node
//! assignment. Neither a route description nor a well-formed assignment is
//! authority by itself: consumers must verify the containing snapshot and the
//! receiving peer's actual mTLS identity. Diagnostics are a separate grant.

use crate::v1::{
    HopSpec, NodeOrigin, OutboundProxyProto, Protocol, ProxyProtoMode, RuleSpec, TunnelDirection,
    TunnelRole,
};
use uuid::Uuid;

/// This signed marker is a required protocol field.
pub const SIGNED_TUNNEL_ROLE_CAPABILITY: &str = "relvo.tunnel-role.v1";

/// Additional mandatory capability for a signed one-hop grant. Its opaque
/// value lives in `RuleSpec.pro_extensions` and must also be authenticated by
/// the receiving grant implementation. A role alone never asserts a grant.
pub const SIGNED_GRANT_CAPABILITY: &str = "relvo.peer-grant.v1";

/// The authenticated rule contains the 32-byte commitment to the mutually
/// approved link. This key is mandatory in the containing envelope as well.
/// The exact link must also be installed at both dedicated endpoints.
pub const SIGNED_PEER_CAPABILITY: &str = "relvo.peer-link.v1";

/// Session offer, per-rule signed marker, and mandatory snapshot extension.
pub const SIGNED_UDP_MUX_CAPABILITY: &str = "relvo.udp-mux.v1";

pub const SIGNED_TUNNEL_UDP_UNAVAILABLE: &str =
    "multiplexed UDP requires a marked UDP-only path without grants";

/// Refuse oversized ingress groups; never authorize a partial/truncated set.
pub const MAX_TUNNEL_PREDECESSORS: usize = 256;

fn canonical_id(id: &str) -> bool {
    if id.len() != 36 {
        return false;
    }
    Uuid::try_parse(id).is_ok_and(|v| {
        !v.is_nil() && v.as_hyphenated().encode_lower(&mut Uuid::encode_buffer()) == id
    })
}

fn local_mtls(h: &HopSpec) -> bool {
    crate::diag::native_scheme(&h.scheme).is_some()
        && matches!(
            NodeOrigin::try_from(h.origin),
            Ok(NodeOrigin::Local | NodeOrigin::Unspecified)
        )
}

/// A versioned selector policy is distinct from a transport capability.
/// The ingress receives an opaque choice and the selected exit receives
/// just its version marker. Built-in route metadata has its own contract.
#[must_use]
pub fn is_ingress_policy(key: &str) -> bool {
    key.strip_prefix("relvo.")
        .and_then(|name| name.strip_suffix(".v1"))
        .is_some_and(|name| !name.is_empty())
        && !matches!(
            key,
            crate::stage::CAPABILITY
                | SIGNED_TUNNEL_ROLE_CAPABILITY
                | SIGNED_GRANT_CAPABILITY
                | SIGNED_PEER_CAPABILITY
                | SIGNED_UDP_MUX_CAPABILITY
        )
}

/// A fixed forward path uses the same local plan at every path length.
/// This predicate also runs before projection. Non-native cases are still
/// subject to their own single-edge checks and authenticated implementations.
#[must_use]
pub fn requires_route_stage(spec: &RuleSpec) -> bool {
    if spec.pro_extensions.contains_key(SIGNED_PEER_CAPABILITY) {
        return spec.pro_extensions.contains_key(crate::stage::CAPABILITY);
    }
    !spec.hops.is_empty()
        && spec.tunnel_direction != i32::from(TunnelDirection::Reverse)
        && !spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
        && !spec.pro_extensions.keys().any(|k| is_ingress_policy(k))
        && spec
            .hops
            .iter()
            .all(|h| local_mtls(h) && !h.pro_extensions.keys().any(|k| is_ingress_policy(k)))
}

/// Syntax only. Authorization requires a registered authenticated factory.
#[must_use]
pub fn is_extension_scheme(scheme: &str) -> bool {
    (1..=64).contains(&scheme.len())
        && !matches!(scheme, "tls" | "wss" | "raw" | "cdn_wss")
        && scheme
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// A transport extension consumes only one direct leg. The signed marker
/// binds the exact scheme and version.
fn assigned_stream(h: &HopSpec, spec: &RuleSpec) -> bool {
    spec.hops.len() == 1
        && h.origin == i32::from(NodeOrigin::Local)
        && is_extension_scheme(&h.scheme)
        && h.pro_extensions.len() == 1
        && h.pro_extensions.get(&h.scheme).is_some_and(|v| v == b"1")
        && h.tunnel_credential.is_empty()
        && h.via_endpoint.is_empty()
        && h.grant_id.is_none()
        && h.proof.is_none()
        && !spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
        && !h.endpoint.is_empty()
        && h.endpoint == h.endpoint.trim()
        && !h.server_name.is_empty()
}

fn validate_grant_shape(spec: &RuleSpec) -> Result<(), &'static str> {
    let Some(envelope) = spec.pro_extensions.get(SIGNED_GRANT_CAPABILITY) else {
        if spec
            .hops
            .iter()
            .any(|h| h.grant_id.is_some() || h.proof.is_some())
        {
            return Err("signed tunnel grant requires a signed extension");
        }
        return Ok(());
    };
    let [hop, tail @ ..] = spec.hops.as_slice() else {
        return Err("missing authorized edge");
    };
    if !tail.is_empty() && !spec.pro_extensions.contains_key(SIGNED_PEER_CAPABILITY) {
        return Err("a delegated path requires an explicit binding");
    }
    if !(1..=8192).contains(&envelope.len())
        || !hop.tunnel_credential.is_empty()
        || !hop.grant_id.as_deref().is_some_and(canonical_id)
        || hop.proof.as_ref().is_none_or(|proof| proof.len() != 64)
    {
        return Err("malformed signed tunnel grant");
    }
    Ok(())
}

/// A peer grant and a local grant are not interchangeable. The latter
/// uses local mTLS, the former also requires a dedicated transport and an
/// authenticated external binding. Only the receiving node may see an
/// additional local edge, which cannot carry another presentation.
fn peer_path(spec: &RuleSpec) -> Result<bool, &'static str> {
    let Some(binding) = spec.pro_extensions.get(SIGNED_PEER_CAPABILITY) else {
        return Ok(false);
    };
    let ([hop, tail @ ..], [target], Some(role)) = (
        spec.hops.as_slice(),
        spec.targets.as_slice(),
        spec.tunnel_assignment.as_ref(),
    ) else {
        return Err("peer link must have a single assigned edge");
    };
    let staged = spec.pro_extensions.contains_key(crate::stage::CAPABILITY);
    if binding.len() != 32
        || spec.pro_extensions.len() != 2 + usize::from(staged)
        || (!tail.is_empty() && !staged)
        || !spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
        || spec.protocol != i32::from(Protocol::Tcp)
        || hop.origin != i32::from(NodeOrigin::Peer)
        || hop.scheme != "tls"
        || hop.server_name.is_empty()
        || hop.endpoint.is_empty()
        || hop.endpoint.trim() != hop.endpoint
        || !hop.via_endpoint.is_empty()
        || !hop.pro_extensions.is_empty()
        || role.predecessor_node_ids.len() > 1
    {
        return Err("invalid signed peer edge");
    }
    if !matches!(spec.matcher_type, 0 | 1)
        || !spec.match_sni.is_empty()
        || !matches!(spec.tunnel_direction, 0 | 1)
        || spec.port_map_mode != i32::from(crate::v1::PortMapMode::PortToPort)
        || !(1..=65535).contains(&spec.listen_port_start)
        || spec.listen_port_end != spec.listen_port_start
        || !matches!(spec.inbound_proxy_proto, 0 | 1)
        || !matches!(spec.outbound_proxy_proto, 0 | 1)
        || !spec.trusted_proxies.is_empty()
        || target.allow_private_lan
        || !(1..=65535).contains(&target.port)
        || target.port == 25
    {
        return Err("unsupported peer rule");
    }
    Ok(true)
}

fn validate_selection(spec: &RuleSpec, role: TunnelRole) -> Result<(), &'static str> {
    if spec.pro_extensions.keys().any(|k| is_ingress_policy(k))
        || spec
            .hops
            .iter()
            .any(|h| h.pro_extensions.keys().any(|k| is_ingress_policy(k)))
    {
        let [h] = spec.hops.as_slice() else {
            return Err("selection requires one signed hop");
        };
        let selected = match role {
            TunnelRole::Ingress => spec.pro_extensions.is_empty() && h.pro_extensions.len() == 1,
            TunnelRole::Egress => {
                h.pro_extensions.is_empty()
                    && spec.pro_extensions.len() == 1
                    && spec.pro_extensions.values().all(|v| v == b"1")
            }
            TunnelRole::Relay | TunnelRole::Unspecified => false,
        };
        if !selected
            || !local_mtls(h)
            || !h.tunnel_credential.is_empty()
            || spec.protocol != i32::from(Protocol::Tcp)
            || spec.tunnel_direction != i32::from(TunnelDirection::Forward)
        {
            return Err("invalid signed selection policy");
        }
    }
    Ok(())
}

/// Check the payload protocols allowed by the existing signed-role capability.
pub fn validate_signed_tunnel_protocol(raw: i32) -> Result<(), &'static str> {
    match Protocol::try_from(raw) {
        Ok(Protocol::Tcp | Protocol::Udp) => Ok(()),
        Ok(Protocol::TcpUdp) => Err(SIGNED_TUNNEL_UDP_UNAVAILABLE),
        Ok(Protocol::Unspecified) | Err(_) => Err("invalid signed tunnel protocol"),
    }
}

fn validate_proxy(spec: &RuleSpec) -> Result<(), &'static str> {
    let inbound = ProxyProtoMode::try_from(spec.inbound_proxy_proto)
        .map_err(|_| "invalid inbound PROXY protocol")?;
    let outbound = OutboundProxyProto::try_from(spec.outbound_proxy_proto)
        .map_err(|_| "invalid outbound PROXY protocol")?;
    if !matches!(inbound, ProxyProtoMode::Unspecified | ProxyProtoMode::Off)
        && spec.trusted_proxies.is_empty()
    {
        return Err("inbound PROXY protocol requires a trusted source");
    }
    if spec.protocol != i32::from(Protocol::Tcp)
        && (inbound == ProxyProtoMode::V1 || outbound == OutboundProxyProto::V1)
    {
        return Err("PROXY protocol v1 requires TCP");
    }
    Ok(())
}

/// Validate the signed declaration for exactly this recipient. Only ordered,
/// contiguous local paths or an explicitly bound peer edge are accepted.
/// This does not validate
/// the enclosing signature, DB membership/lifecycle, actual transport or peer.
pub fn validate_tunnel_assignment(
    spec: &RuleSpec,
    local_node_id: &str,
) -> Result<TunnelRole, &'static str> {
    let a = spec
        .tunnel_assignment
        .as_ref()
        .ok_or("missing signed tunnel assignment")?;
    if !canonical_id(&a.recipient_node_id) || a.recipient_node_id != local_node_id {
        return Err("invalid tunnel assignment recipient");
    }
    validate_signed_tunnel_protocol(spec.protocol)?;
    validate_proxy(spec)?;
    let mux = spec.pro_extensions.get(SIGNED_UDP_MUX_CAPABILITY);
    if spec.protocol == i32::from(Protocol::Udp) {
        if mux.is_none_or(|value| value != b"1")
            || spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
            || spec.hops.iter().any(|hop| {
                (!local_mtls(hop) && !assigned_stream(hop, spec))
                    || !hop.tunnel_credential.is_empty()
                    || hop.grant_id.is_some()
                    || hop.proof.is_some()
            })
        {
            return Err(SIGNED_TUNNEL_UDP_UNAVAILABLE);
        }
    } else if mux.is_some() {
        return Err("UDP capability is not valid on a TCP tunnel");
    }
    validate_grant_shape(spec)?;
    let peer = peer_path(spec)?;
    let role = TunnelRole::try_from(a.role).map_err(|_| "unknown tunnel role")?;
    let staged = crate::stage::Stage::for_recipient(spec, role)?.is_some();
    if spec.hops.iter().any(|hop| hop.scheme == "cdn_wss") && (!staged || peer) {
        return Err("enrolled CDN requires a local forward plan");
    }
    if staged != requires_route_stage(spec) || (!staged && spec.hops.len() != 1) {
        return Err("expected a local route plan or one independently authorized edge");
    }
    validate_selection(spec, role)?;
    for (i, h) in spec.hops.iter().enumerate() {
        if usize::try_from(h.hop_index) != Ok(i)
            || !canonical_id(&h.node_id)
            || spec.hops[..i].iter().any(|prev| prev.node_id == h.node_id)
        {
            return Err("invalid or repeated signed tunnel hop");
        }
        if local_mtls(h) {
            if h.pro_extensions.keys().any(|key| {
                !(is_ingress_policy(key) || staged && !peer && crate::stage::is_policy(key))
            }) {
                return Err("extension transport cannot be marked as a native hop");
            }
        } else if !peer && !assigned_stream(h, spec) {
            return Err("signed tunnel requires a supported local certificate transport");
        }
    }
    if role == TunnelRole::Ingress {
        if a.hop_index.is_some()
            || !a.predecessor_node_ids.is_empty()
            || spec.hops.iter().any(|h| h.node_id == local_node_id)
        {
            return Err("invalid ingress tunnel assignment");
        }
        return Ok(role);
    }
    if !matches!(role, TunnelRole::Relay | TunnelRole::Egress) {
        return Err("unspecified tunnel role");
    }
    if a.hop_index != Some(0)
        || spec.hops[0].node_id != local_node_id
        || (role == TunnelRole::Egress) != (spec.hops.len() == 1)
    {
        return Err("receiver role does not match signed hop");
    }
    let prev = &a.predecessor_node_ids;
    if !(1..=MAX_TUNNEL_PREDECESSORS).contains(&prev.len())
        || prev.windows(2).any(|pair| pair[0] >= pair[1])
        || !prev.iter().all(|id| canonical_id(id))
    {
        return Err("invalid tunnel predecessor set");
    }
    if spec
        .hops
        .iter()
        .any(|hop| prev.binary_search(&hop.node_id).is_ok())
    {
        return Err("predecessor also appears on local route");
    }
    Ok(role)
}
