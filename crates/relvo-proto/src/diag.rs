//! Common contract for one diagnostic transfer. The authenticated session
//! marker is the 16-byte UUID of a fresh, local offer on each `ResumeCheck`.
use crate::{Message, v1::DiagThroughputPermit};

pub const THROUGHPUT_CAPABILITY: &str = "relvo.diag-throughput.v1";
pub const PAYLOAD_BYTES: u32 = 1024 * 1024 - 1024;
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
use crate::{SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY, validate_tunnel_assignment};

/// Only native certificate-authenticated transports can be measured.
#[must_use]
pub fn native_scheme(scheme: &str) -> Option<&'static str> {
    match scheme {
        "tls" => Some("tls"),
        "wss" => Some("wss"),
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
        || hop.endpoint != permit.endpoint
        || rule.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
        || rule.pro_extensions.contains_key(SIGNED_PEER_CAPABILITY)
        || rule
            .hops
            .iter()
            .any(|h| !h.tunnel_credential.is_empty() || h.proof.is_some() || h.grant_id.is_some())
    {
        return false;
    }
    match permit.operation() {
        DiagOperation::Prepare => {
            audience == permit.target_node_id
                && local.hop_index == Some(permit.hop_index)
                && local.predecessor_node_ids.contains(&permit.source_node_id)
        }
        DiagOperation::Start => {
            audience == permit.source_node_id
                && match assignment {
                    TunnelRole::Ingress => permit.hop_index == 0,
                    TunnelRole::Relay => {
                        local.hop_index.and_then(|index| index.checked_add(1))
                            == Some(permit.hop_index)
                    }
                    _ => false,
                }
        }
        DiagOperation::Unspecified => false,
    }
}
