//! Shared structural checks on a *previously authenticated* per-node
//! assignment. Neither a route description nor a well-formed assignment is
//! authority by itself: consumers must verify the containing snapshot and the
//! receiving peer's actual mTLS identity. Diagnostics are a separate grant.

use crate::v1::{HopSpec, NodeOrigin, Protocol, RuleSpec, TunnelRole};
use uuid::Uuid;

/// Mandatory signed marker; deliberately not stored in a Pro extension map.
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
    "multiplexed UDP requires a marked UDP-only TLS/WSS path without grants or Proxy Protocol";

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

/// A private extension consumes only the initial, direct leg. There is
/// no RV scheme code for a subsequent extension hop. The signed marker
/// binds the exact scheme and version.
fn assigned_stream(h: &HopSpec, spec: &RuleSpec) -> bool {
    spec.hops.len() == 1
        && h.origin == i32::from(NodeOrigin::Local)
        && matches!(h.scheme.as_str(), "quic" | "striped_mux")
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
    let [hop] = spec.hops.as_slice() else {
        return Err("signed tunnel grant requires exactly one hop");
    };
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
/// authenticated external binding. No other hop may occur on a peer path.
fn peer_path(spec: &RuleSpec) -> Result<bool, &'static str> {
    let Some(binding) = spec.pro_extensions.get(SIGNED_PEER_CAPABILITY) else {
        return Ok(false);
    };
    let ([hop], [target], Some(role)) = (
        spec.hops.as_slice(),
        spec.targets.as_slice(),
        spec.tunnel_assignment.as_ref(),
    ) else {
        return Err("peer link must have a single assigned edge");
    };
    if binding.len() != 32
        || spec.pro_extensions.len() != 2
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

/// Check the payload protocols allowed by the existing signed-role capability.
pub fn validate_signed_tunnel_protocol(raw: i32) -> Result<(), &'static str> {
    match Protocol::try_from(raw) {
        Ok(Protocol::Tcp | Protocol::Udp) => Ok(()),
        Ok(Protocol::TcpUdp) => Err(SIGNED_TUNNEL_UDP_UNAVAILABLE),
        Ok(Protocol::Unspecified) | Err(_) => Err("invalid signed tunnel protocol"),
    }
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
    let mux = spec.pro_extensions.get(SIGNED_UDP_MUX_CAPABILITY);
    if spec.protocol == i32::from(Protocol::Udp) {
        if mux.is_none_or(|value| value != b"1")
            || spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
            || !matches!(spec.inbound_proxy_proto, 0 | 1)
            || !matches!(spec.outbound_proxy_proto, 0 | 1)
            || !spec.trusted_proxies.is_empty()
            || spec.cutoff_mode == i32::from(crate::v1::CutoffMode::ForceTerminate)
            || spec.hops.iter().any(|hop| {
                !local_mtls(hop)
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
    if !(1..=3).contains(&spec.hops.len()) {
        return Err("signed tunnel path requires one to three hops");
    }
    for (i, h) in spec.hops.iter().enumerate() {
        if usize::try_from(h.hop_index) != Ok(i)
            || !canonical_id(&h.node_id)
            || spec.hops[..i].iter().any(|prev| prev.node_id == h.node_id)
        {
            return Err("invalid or repeated signed tunnel hop");
        }
        if local_mtls(h) {
            if h.pro_extensions.contains_key("quic") || h.pro_extensions.contains_key("striped_mux")
            {
                return Err("extension transport cannot be marked as a native hop");
            }
        } else if !peer && !assigned_stream(h, spec) {
            return Err("signed tunnel requires a supported local certificate transport");
        }
    }
    let role = TunnelRole::try_from(a.role).map_err(|_| "unknown tunnel role")?;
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
    let i = a
        .hop_index
        .and_then(|v| usize::try_from(v).ok())
        .ok_or("missing receiver hop index")?;
    let h = spec.hops.get(i).ok_or("receiver hop index outside path")?;
    if h.node_id != local_node_id || (role == TunnelRole::Egress) != (i + 1 == spec.hops.len()) {
        return Err("receiver role does not match signed hop");
    }
    let prev = &a.predecessor_node_ids;
    if !(1..=MAX_TUNNEL_PREDECESSORS).contains(&prev.len())
        || prev.windows(2).any(|pair| pair[0] >= pair[1])
        || !prev.iter().all(|id| canonical_id(id))
    {
        return Err("invalid tunnel predecessor set");
    }
    if i == 0 {
        if spec
            .hops
            .iter()
            .any(|hop| prev.binary_search(&hop.node_id).is_ok())
        {
            return Err("first-hop predecessor also appears on signed path");
        }
    } else if prev.len() != 1 || prev[0] != spec.hops[i - 1].node_id {
        return Err("tunnel predecessor is not the previous signed hop");
    }
    Ok(role)
}
