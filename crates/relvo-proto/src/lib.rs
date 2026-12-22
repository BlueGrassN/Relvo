#![forbid(unsafe_code)]

pub mod canonical;
pub mod diag;
mod rate_limit;
pub mod rule_failure;
pub mod stage;
pub mod traffic_page;
mod tunnel_assignment;

pub use tunnel_assignment::{
    MAX_TUNNEL_PREDECESSORS, SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY,
    SIGNED_TUNNEL_ROLE_CAPABILITY, SIGNED_TUNNEL_UDP_UNAVAILABLE, SIGNED_UDP_MUX_CAPABILITY,
    is_extension_scheme, is_ingress_policy, requires_route_stage, validate_signed_tunnel_protocol,
    validate_tunnel_assignment,
};

#[allow(clippy::all, clippy::pedantic)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/relvo.v1.rs"));
}

impl v1::RuleDeltaOp {
    /// The affected rule ID, or `None` if the operation is missing.
    #[must_use]
    pub fn rule_id(&self) -> Option<&str> {
        use v1::rule_delta_op::Op;
        Some(match self.op.as_ref()? {
            Op::Rule(rule) => &rule.rule_id,
            Op::EgressPolicy(policy) => &policy.rule_id,
            Op::DeleteRule(id) | Op::DeleteEgress(id) => id,
        })
    }
}

/// Wire schema supported by both panel and agent. Zero is never valid.
pub const CONTROL_PROTOCOL_REVISION: u32 = 5;

/// Bound the ordered private control list, including the preferred endpoint.
pub const MAX_CONTROL_ENDPOINTS: usize = 64;

/// Traffic producers and the hub must agree before a sequence is handed off.
pub const MAX_TRAFFIC_ITEMS: usize = 4096;
pub const MAX_CONTROL_FRAME_BYTES: usize = 8 * 1024 * 1024;

pub use prost::Message;

impl v1::CaRotation {
    /// No maps or client-controlled extension bytes are signed. Bind the
    /// exact one-use request ID, previous trust digest, node and epoch.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.panel_signature.clear();
        let mut out = b"relvo-v1|ca-rotation|".to_vec();
        out.extend(unsigned.encode_to_vec());
        out
    }
}
