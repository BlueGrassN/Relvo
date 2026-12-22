//! Common contract for one diagnostic transfer. The authenticated session
//! marker is the 16-byte UUID of a fresh, local offer on each `ResumeCheck`.
use crate::{Message, v1::DiagThroughputPermit};

pub const THROUGHPUT_CAPABILITY: &str = "relvo.diag-throughput.v1";
pub const DEFAULT_PAYLOAD_BYTES: u32 = 64 * 1024 * 1024;
pub const MAX_PAYLOAD_BYTES: u32 = 256 * 1024 * 1024;
pub const MIN_BANDWIDTH_BPS: u64 = 8 * 1024;
pub const MAX_BANDWIDTH_BPS: u64 = 10_000_000_000;

/// Applied before dispatch, before the agent reserves a slot and before I/O.
/// A zero bandwidth field on the signed command means no additional rate cap.
#[must_use]
pub fn valid_transfer(protocol: &str, streams: u32, duration: u32, bytes: u32, bps: u64) -> bool {
    (1..=MAX_DURATION_SECS).contains(&duration)
        && (1024..=MAX_PAYLOAD_BYTES).contains(&bytes)
        && (bps == 0 || (MIN_BANDWIDTH_BPS..=MAX_BANDWIDTH_BPS).contains(&bps))
        && match protocol {
            "tcp" => (1..=8).contains(&streams),
            "udp" => streams == 1,
            _ => false,
        }
}

pub const MAX_DURATION_SECS: u32 = 15;
pub const HANDSHAKE_SECS: i64 = 5;

/// The permit contains no maps, repeated fields or unknown values preserved by
/// prost. The two roles, both node identities and the audience's local session
/// and snapshot are inside these signed bytes.
#[must_use]
pub fn signing_input(permit: &DiagThroughputPermit) -> Vec<u8> {
    let mut payload = b"relvo-v1|diag-throughput-permit|".to_vec();
    payload.extend_from_slice(&permit.encode_to_vec());
    payload
}

use crate::v1::{DiagOperation, RouteLifecycleState, RuleSpec, TunnelRole};
use crate::{requires_route_stage, validate_tunnel_assignment};

/// Only native certificate-authenticated transports can be measured.
#[must_use]
pub fn native_scheme(scheme: &str) -> Option<&'static str> {
    match scheme {
        "tls" => Some("tls"),
        "wss" => Some("wss"),
        "cdn_wss" => Some("cdn_wss"),
        _ => None,
    }
}

/// Test one audience's independently verified rule. A diagnostic route is
/// exactly one directed edge, even when the business route contains relays.
/// In particular no downstream hop can be dialled by skipping a predecessor.
#[must_use]
pub fn allows_edge(rule: &RuleSpec, permit: &DiagThroughputPermit, audience: &str) -> bool {
    let Ok(assignment) = validate_tunnel_assignment(rule, audience) else {
        return false;
    };
    let Some(local) = rule.tunnel_assignment.as_ref() else {
        return false;
    };
    let Some(hop) = rule.hops.get(permit.hop_index as usize) else {
        return false;
    };
    if rule.lifecycle_state != i32::from(RouteLifecycleState::Active)
        || rule.rule_id != permit.rule_id
        || rule.version != permit.rule_version
        || rule.targets.len() != 1
        || permit.source_node_id == permit.target_node_id
        || permit.ingress_node_id != permit.source_node_id
        || hop.node_id != permit.target_node_id
        || native_scheme(&hop.scheme) != Some(permit.scheme.as_str())
        || hop.endpoint.is_empty()
        || (permit.protocol == "udp" && !hop.via_endpoint.is_empty())
        || hop.endpoint != permit.endpoint
        || !requires_route_stage(rule)
        || rule
            .hops
            .iter()
            .any(|h| !h.tunnel_credential.is_empty() || h.proof.is_some() || h.grant_id.is_some())
    {
        return false;
    }
    match permit.operation() {
        DiagOperation::Prepare | DiagOperation::Listener => {
            audience == permit.target_node_id
                && permit.hop_index == 0
                && local.hop_index == Some(0)
                && local.predecessor_node_ids.contains(&permit.source_node_id)
        }
        DiagOperation::Start => {
            audience == permit.source_node_id
                && match assignment {
                    TunnelRole::Ingress => permit.hop_index == 0,
                    TunnelRole::Relay => permit.hop_index == 1,
                    _ => false,
                }
        }
        DiagOperation::Unspecified => false,
    }
}

/// Resolve the ordered set of authorized destinations for one outgoing
/// signed projection. A provider must reject malformed membership.
pub trait Members: Send + Sync {
    fn adjacent(
        &self,
        source: uuid::Uuid,
        rule: &RuleSpec,
        local_index: usize,
    ) -> Result<Vec<crate::v1::HopSpec>, &'static str>;

    /// Local observation from a completed, authenticated single-hop echo.
    /// The destination comes from the installed route, never the reply.
    fn observed_echo(&self, _hop: &crate::v1::HopSpec, _rtt: std::time::Duration) {}
}

/// Transport identity as projected independently on either end of an edge.
/// Hop ordinals and source-only policy metadata are local to a projection.
#[must_use]
pub fn same_member(a: &crate::v1::HopSpec, b: &crate::v1::HopSpec) -> bool {
    let identity = |mut hop: crate::v1::HopSpec| {
        hop.hop_index = 0;
        hop.pro_extensions.clear();
        hop
    };
    identity(a.clone()) == identity(b.clone())
}

/// Project the requested outgoing edge from a signed local rule. Without
/// a registered resolver, policy-bound choices are unavailable.
pub fn adjacent(
    provider: Option<&dyn Members>,
    source: uuid::Uuid,
    rule: &RuleSpec,
    index: usize,
) -> Result<Vec<crate::v1::HopSpec>, &'static str> {
    let hop = rule.hops.get(index).ok_or("missing outgoing hop")?;
    let choices = if hop
        .pro_extensions
        .keys()
        .any(|key| crate::stage::is_policy(key))
    {
        provider
            .ok_or("missing member resolver")?
            .adjacent(source, rule, index)?
    } else {
        vec![hop.clone()]
    };
    if choices.iter().any(|item| {
        item.node_id == source.to_string()
            || item.grant_id.is_some()
            || item.proof.is_some()
            || !item.tunnel_credential.is_empty()
            || item.origin != hop.origin
            || item.scheme != hop.scheme
            || native_scheme(&item.scheme).is_none()
            || item.endpoint.is_empty()
    }) {
        return Err("invalid diagnostic edge");
    }
    Ok(choices)
}
