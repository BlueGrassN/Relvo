//! A panel embedding must opt into each certificate-only stream transport.
//! Registration is static. Listener advertisements belong to the individual
//! node and are rechecked when projecting every signed generation.

use crate::{
    error::ApiError,
    services::route::{extension::PathPolicy, model::RouteInput},
};
use serde_json::Value;
type TargetPolicy = fn(&RouteInput) -> Result<(), ApiError>;

#[derive(Clone, Copy, Default)]
pub struct AssignedStreams {
    pub(crate) path_limit: Option<std::num::NonZeroU8>,
    schemes: &'static [&'static str],
    shared_ports: &'static [&'static str],
    udp_streams: &'static [&'static str],
    reverse_streams: &'static [&'static str],
    policy: Option<&'static dyn PathPolicy>,
    pub(crate) targets: Option<TargetPolicy>,
}

impl AssignedStreams {
    /// An embedding with a local plan compiler can override the static
    /// path limit. Node credentials and transport checks still apply.
    #[must_use]
    pub fn with_path_limit(mut self, limit: std::num::NonZeroU8) -> Self {
        self.path_limit = Some(limit);
        self
    }

    pub fn path_limit(self) -> u8 {
        self.path_limit.map_or(3, std::num::NonZeroU8::get)
    }

    pub(crate) fn valid_name(scheme: &str) -> bool {
        relvo_proto::is_extension_scheme(scheme)
    }

    pub fn new(schemes: &'static [&'static str]) -> Result<Self, &'static str> {
        for (i, name) in schemes.iter().enumerate() {
            // Mirrors the signed v1 tunnel-assignment contract.
            if !Self::valid_name(name) || schemes[..i].contains(name) {
                return Err("invalid or duplicate assigned stream scheme");
            }
        }
        Ok(Self {
            path_limit: None,
            schemes,
            shared_ports: &[],
            udp_streams: &[],
            reverse_streams: &[],
            policy: None,
            targets: None,
        })
    }

    /// Allow registered transports on a different socket protocol to
    /// reuse the numeric port of the default listener.
    #[must_use]
    pub fn with_shared_ports(mut self, schemes: &'static [&'static str]) -> Self {
        self.shared_ports = schemes;
        self
    }

    /// Opt registered, certificate-bound transports into shared, signed UDP
    /// streams with per-client associations. No extension opts in by default.
    #[must_use]
    pub fn with_udp_streams(mut self, schemes: &'static [&'static str]) -> Self {
        self.udp_streams = schemes;
        self
    }

    pub(crate) fn supports_udp(self, scheme: &str) -> bool {
        self.supports(scheme) && self.udp_streams.contains(&scheme)
    }

    /// A return stream is dialed by the exit against the pinned ingress.
    /// Only explicitly registered certificate transports can opt in.
    #[must_use]
    pub fn with_reverse_streams(mut self, schemes: &'static [&'static str]) -> Self {
        self.reverse_streams = schemes;
        self
    }

    pub(crate) fn supports_reverse(self, scheme: &str) -> bool {
        self.supports(scheme) && self.reverse_streams.contains(&scheme)
    }

    pub(crate) fn supports_port(self, scheme: &str, same_port: bool) -> bool {
        self.supports(scheme) && (!same_port || self.shared_ports.contains(&scheme))
    }

    #[must_use]
    pub fn with_path_policy(mut self, policy: &'static dyn PathPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    #[must_use]
    pub fn with_target_policy(mut self, policy: TargetPolicy) -> Self {
        self.targets = Some(policy);
        self
    }

    pub(crate) fn policy_for(self, input: &RouteInput) -> Option<&'static dyn PathPolicy> {
        self.policy.filter(|p| {
            input
                .hops
                .iter()
                .any(|h| h.selection.is_some() || p.supports(&h.scheme))
        })
    }

    pub(crate) fn supports(self, scheme: &str) -> bool {
        self.schemes.contains(&scheme)
    }

    /// Only explicitly advertised, manually installed listeners qualify.
    /// The ordinary node address/port and the automatic TLS enrollment
    /// address are never inferred to be listeners for another transport.
    #[must_use]
    pub fn listener(self, tunnel: &Value, scheme: &str) -> Option<String> {
        if !self.supports(scheme) {
            return None;
        }
        crate::services::node::validate::assigned_address(tunnel, scheme, self)
    }
}
