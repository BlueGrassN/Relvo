//! A signed, recipient-local route. The plan ID is a consistency check,
//! never an authentication mechanism. Peers still require mutual TLS and
//! the signed predecessor, protocol, role and destination checks.
use crate::v1::{RuleSpec, TunnelDirection, TunnelRole};

pub const CAPABILITY: &str = "relvo.route-stage.v1";

/// Syntax for a registered per-edge policy. The payload stays opaque:
/// snapshot verification and the runtime must require a registered handler.
#[must_use]
pub fn is_policy(key: &str) -> bool {
    key.strip_prefix("relvo.")
        .and_then(|s| s.strip_suffix("-policy.v2"))
        .is_some_and(|name| {
            (1..=64).contains(&name.len())
                && name.as_bytes()[0].is_ascii_lowercase()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stage {
    pub plan: [u8; 16],
    /// Number of edges still to cross (zero only at the exit).
    pub remaining: u8,
}

impl Stage {
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = self.plan.to_vec();
        bytes.push(self.remaining);
        bytes
    }

    /// Signed local metering preference. The choice is not transmitted in
    /// the forwarding frame and never grants a new route or predecessor.
    #[must_use]
    pub fn encode_directional(self) -> Vec<u8> {
        let mut bytes = self.encode();
        bytes.push(1);
        bytes
    }

    #[must_use]
    pub fn directional(data: &[u8]) -> bool {
        data.len() == 18 && data[17] == 1
    }

    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        let data = if Self::directional(data) {
            &data[..17]
        } else {
            data
        };
        let (&remaining, tag) = data.split_last().ok_or("missing route stage")?;
        let plan = tag.try_into().map_err(|_| "invalid route stage length")?;
        if plan == [0; 16] {
            return Err("empty route plan identifier");
        }
        Ok(Self { plan, remaining })
    }

    /// Check the complete path before projection, and again on each local slice.
    pub fn validate_path(rule: &RuleSpec) -> Result<(), &'static str> {
        if rule.tunnel_direction != i32::from(TunnelDirection::Forward)
            || rule
                .pro_extensions
                .keys()
                .any(|k| k != CAPABILITY && k != crate::SIGNED_UDP_MUX_CAPABILITY)
            || rule.hops.iter().any(|h| {
                h.origin != i32::from(crate::v1::NodeOrigin::Local)
                    || crate::diag::native_scheme(&h.scheme).is_none()
                    || h.pro_extensions.len() > 1
                    || h.pro_extensions.iter().any(|(key, data)| {
                        !is_policy(key) || data.is_empty() || data.len() > 128 * 1024
                    })
                    || h.grant_id.is_some()
                    || h.proof.is_some()
                    || !h.tunnel_credential.is_empty()
            })
        {
            return Err("unsupported local route path");
        }
        Ok(())
    }

    /// Run after the shared assignment checks. An ingress knows just its
    /// next hop, a relay knows itself and its next hop, and an exit itself.
    pub fn for_recipient(spec: &RuleSpec, role: TunnelRole) -> Result<Option<Self>, &'static str> {
        let Some(raw) = spec.pro_extensions.get(CAPABILITY) else {
            return Ok(None);
        };
        let stage = Self::parse(raw)?;
        let valid = match role {
            TunnelRole::Ingress => spec.hops.len() == 1 && stage.remaining > 0,
            TunnelRole::Relay => spec.hops.len() == 2 && (1..u8::MAX).contains(&stage.remaining),
            TunnelRole::Egress => spec.hops.len() == 1 && stage.remaining == 0,
            TunnelRole::Unspecified => false,
        };
        // A selector belongs to the only outbound hop. Never accept it on
        // the receiver's identity, at the exit, or on a delegated peer leg.
        let outgoing = match role {
            TunnelRole::Ingress => Some(0),
            TunnelRole::Relay => Some(1),
            _ => None,
        };
        let peer = spec.pro_extensions.get(crate::SIGNED_PEER_CAPABILITY);
        if spec.hops.iter().enumerate().any(|(index, hop)| {
            !hop.pro_extensions.is_empty() && (Some(index) != outgoing || peer.is_some())
        }) {
            return Err("invalid stage extension placement");
        }
        if let Some(binding) = peer {
            // The first credential terminates here. Any outgoing edge is
            // a native authenticated hop on the receiving node's own plan.
            let continuation = match role {
                TunnelRole::Ingress => stage.remaining == 2,
                TunnelRole::Relay => {
                    stage.remaining == 1
                        && spec.hops.get(1).is_some_and(|h| {
                            h.origin == i32::from(crate::v1::NodeOrigin::Local)
                                && matches!(h.scheme.as_str(), "tls" | "wss")
                                && h.grant_id.is_none()
                                && h.proof.is_none()
                                && h.tunnel_credential.is_empty()
                                && h.pro_extensions.is_empty()
                                && h.via_endpoint.is_empty()
                                && !h.endpoint.is_empty()
                                && !h.server_name.is_empty()
                        })
                }
                _ => false,
            };
            if !continuation
                || binding.get(..16) != Some(stage.plan.as_slice())
                || spec.tunnel_direction != i32::from(TunnelDirection::Forward)
            {
                return Err("invalid delegated route plan");
            }
        } else {
            Self::validate_path(spec)?;
        }
        if !valid {
            return Err("invalid route stage assignment");
        }
        Ok(Some(stage))
    }
}
