//! A panel embedding must opt into each certificate-only stream transport.
//! Registration is static. Listener advertisements belong to the individual
//! node and are rechecked when projecting every signed generation.

use serde_json::Value;

#[derive(Clone, Copy, Default)]
pub struct AssignedStreams {
    schemes: &'static [&'static str],
    pub(crate) weighted_tls: bool,
}

impl AssignedStreams {
    pub(crate) fn known(scheme: &str) -> bool {
        matches!(scheme, "quic" | "striped_mux")
    }

    pub fn new(schemes: &'static [&'static str]) -> Result<Self, &'static str> {
        for (i, name) in schemes.iter().enumerate() {
            // Mirrors the signed v1 tunnel-assignment contract.
            if !Self::known(name) || schemes[..i].contains(name) {
                return Err("invalid or duplicate assigned stream scheme");
            }
        }
        Ok(Self {
            schemes,
            weighted_tls: false,
        })
    }

    /// Opt in to weighted pairs of native TLS listeners independently
    /// of any other installed stream transports.
    #[must_use]
    pub fn with_weighted_tls(mut self) -> Self {
        self.weighted_tls = true;
        self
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
        crate::services::node::validate::manual_address(tunnel, Some(scheme))
    }
}
