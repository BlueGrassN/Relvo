#![forbid(unsafe_code)]

pub mod canonical;
pub mod diag;
mod rate_limit;
mod tunnel_assignment;
pub mod weighted;

pub use tunnel_assignment::{
    MAX_TUNNEL_PREDECESSORS, SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY,
    SIGNED_TUNNEL_ROLE_CAPABILITY, SIGNED_TUNNEL_UDP_UNAVAILABLE, SIGNED_UDP_MUX_CAPABILITY,
    validate_signed_tunnel_protocol, validate_tunnel_assignment,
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
pub const CONTROL_PROTOCOL_REVISION: u32 = 2;

/// Traffic producers and the hub must agree before a sequence is handed off.
pub const MAX_TRAFFIC_ITEMS: usize = 4096;
pub const MAX_CONTROL_FRAME_BYTES: usize = 8 * 1024 * 1024;

pub use prost::Message;
