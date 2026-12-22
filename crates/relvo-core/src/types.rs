use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use relvo_proto::v1::{DnsPolicy, LegRole, Protocol};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ConnectionContext {
    pub peer_addr: SocketAddr,
    pub client_addr: IpAddr,
    pub local_addr: SocketAddr,
    pub rule_id: Option<Uuid>,
    pub sni: Option<String>,
    pub protocol: Protocol,
    pub pro_extensions: HashMap<String, Bytes>,
}

/// Core-local federation grant presented on a hop (mirror of the RV
/// frame `GrantAuth` wire fields). Defined here so core route types do
/// not expose transport wire types directly; convert with `From` at
/// the frame boundary. The proof is a signature and must never be
/// printed (manual `Debug` below redacts `ResolvedHop` grants).
#[derive(Clone, PartialEq, Eq)]
pub struct HopGrant {
    pub grant_id: Uuid,
    pub proof: Vec<u8>,
}

impl From<HopGrant> for relvo_transport::frame::GrantAuth {
    fn from(grant: HopGrant) -> Self {
        Self {
            grant_id: grant.grant_id,
            proof: grant.proof,
        }
    }
}

impl From<&HopGrant> for relvo_transport::frame::GrantAuth {
    fn from(grant: &HopGrant) -> Self {
        Self {
            grant_id: grant.grant_id,
            proof: grant.proof.clone(),
        }
    }
}

impl From<relvo_transport::frame::GrantAuth> for HopGrant {
    fn from(grant: relvo_transport::frame::GrantAuth) -> Self {
        Self {
            grant_id: grant.grant_id,
            proof: grant.proof,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedHop {
    pub hop_index: u32,
    pub node_id: Uuid,
    pub scheme: String,
    pub endpoint: String,
    pub via_endpoint: Option<String>,
    pub server_name: Option<String>,
    pub pinned_spki_sha256: Option<String>,
    pub tunnel_credential: Option<Bytes>,
    /// Federation grant for this hop, when provisioned. Presented to
    /// the receiving tunnel node in the RV frame (`FLAG_HAS_GRANT`);
    /// absence means no grant is presented.
    pub grant: Option<HopGrant>,
    pub pro_extensions: HashMap<String, Bytes>,
}

impl ResolvedHop {
    pub(crate) fn selects_stage(&self) -> bool {
        self.pro_extensions
            .keys()
            .any(|key| relvo_proto::stage::is_policy(key))
    }

    pub(crate) fn valid_stage_metadata(&self) -> bool {
        self.pro_extensions
            .contains_key(relvo_proto::stage::CAPABILITY)
            && (self.pro_extensions.len() == 1
                || (self.grant.is_none()
                    && self.pro_extensions.len() == 2
                    && self.pro_extensions.iter().any(|(key, data)| {
                        relvo_proto::stage::is_policy(key)
                            && !data.is_empty()
                            && data.len() <= 128 * 1024
                    })))
    }
}

// Manual Debug: `tunnel_credential` is a secret and must never be printed.
impl fmt::Debug for ResolvedHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedHop")
            .field("hop_index", &self.hop_index)
            .field("node_id", &self.node_id)
            .field("scheme", &self.scheme)
            .field("endpoint", &self.endpoint)
            .field("via_endpoint", &self.via_endpoint)
            .field("server_name", &self.server_name)
            .field("pinned_spki_sha256", &self.pinned_spki_sha256)
            .field(
                "tunnel_credential",
                &self.tunnel_credential.as_ref().map(|_| "[REDACTED]"),
            )
            .field("grant", &self.grant.as_ref().map(|_| "[REDACTED]"))
            .field("pro_extensions", &self.pro_extensions)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct TargetEndpoint {
    pub host: String,
    pub port: u16,
    pub weight: u32,
    pub dns_policy: DnsPolicy,
    pub allow_private_lan: bool,
}

#[derive(Debug, Clone)]
pub struct RouteDecision {
    pub rule_id: Uuid,
    pub hops: Vec<ResolvedHop>,
    pub target: Option<TargetEndpoint>,
    pub pro_extensions: HashMap<String, Bytes>,
}

#[derive(Debug, Clone)]
pub struct BillingUsageInput {
    pub rule_id: Uuid,
    pub user_id: Uuid,
    pub leg_role: LegRole,
    pub raw_in: u64,
    pub raw_out: u64,
    pub wire_rx: u64,
    pub wire_tx: u64,
    pub diag_bytes: u64,
    pub timestamp_unix: i64,
    /// Fixed-point basis points (`10_000` == `1.0000x`).
    pub tx_multiplier_bps: u32,
    pub rx_multiplier_bps: u32,
    pub header_calib_bps: u32,
}

#[derive(Debug, Clone)]
pub struct VerifiedPeerGrant {
    pub grant_id: Uuid,
    pub issuer_panel_id: String,
    pub subject_rule_id: Option<Uuid>,
    pub max_speed_bps: Option<u64>,
    pub expires_at_unix: i64,
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("route not found for rule {0}")]
    RouteNotFound(Uuid),
    #[error("access denied by policy: {0}")]
    PolicyDenied(String),
    #[error("ssrf or blocked target error: {0}")]
    BlockedTarget(String),
    #[error("peer grant rejected: {0}")]
    InvalidGrant(String),
    #[error("transport failure: {0}")]
    Transport(#[from] relvo_transport::TransportError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("core internal error: {0}")]
    Internal(String),
}
