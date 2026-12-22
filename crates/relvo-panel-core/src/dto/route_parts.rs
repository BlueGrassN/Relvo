//! Nested route parts: hop, target, guard and rate-limit DTOs.
//!
//! Split from `route.rs` by responsibility. Secret handling for
//! `HopDto::tunnel_credential` / `proof`: hex-encoded on the wire,
//! accepted on input, never serialized back out, redacted in `Debug`.

use std::fmt;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::{DnsPolicy, NodeOrigin};
use super::secret::SecretString;
fn default_target_weight() -> u32 {
    1
}

/// One forwarding hop, mirror of proto `HopSpec` (minus `pro_extensions`).
///
/// Storage warning: `tunnel_credential` and `proof` are
/// `skip_serializing`, so a service that persists hops by serializing
/// this DTO into `hops_json` would silently drop them and restored
/// routes would reach agents unauthenticated. Services MUST extract
/// those secrets into their own secret storage before serializing
/// hops for persistence, or use a dedicated internal persisted hop
/// type; the REST response shape must keep omitting them.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HopDto {
    /// Placement metadata owned by a registered path provider. Empty on
    /// ordinary paths. Never infer a fixed route if the provider is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub selection: Option<serde_json::Value>,
    pub hop_index: u32,
    pub node_id: Uuid,
    /// Required transport identifier.
    pub scheme: String,
    pub endpoint: String,
    #[serde(default)]
    pub via_endpoint: String,
    #[serde(default)]
    pub server_name: String,
    /// Expected SPKI SHA-256 pin, 64 lowercase hex chars; empty = no pin.
    #[serde(default)]
    pub pinned_spki_sha256: String,
    /// Hop tunnel credential, hex-encoded. Input-only: never emitted in
    /// responses and redacted in `Debug`.
    #[serde(default, skip_serializing)]
    pub tunnel_credential: Option<SecretString>,
    #[serde(default)]
    pub origin: NodeOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<Uuid>,
    /// Federation grant proof, hex-encoded. Input-only like the credential.
    #[serde(default, skip_serializing)]
    pub proof: Option<SecretString>,
}

impl HopDto {
    /// A referenced group is authoritative for membership. The stored
    /// endpoint alone cannot prove that a node still participates.
    #[must_use]
    pub fn group_id(&self) -> Option<Uuid> {
        self.selection.as_ref().and_then(Self::selection_group_id)
    }

    fn selection_group_id(selection: &serde_json::Value) -> Option<Uuid> {
        let value = selection.get("group_id")?.as_str()?;
        Uuid::parse_str(value).ok().filter(|id| !id.is_nil())
    }

    #[must_use]
    pub fn includes(&self, node: Uuid, membership: impl FnOnce(Uuid) -> bool) -> bool {
        if self.selection.is_some() {
            self.group_id().is_some_and(membership)
        } else {
            self.node_id == node
        }
    }
}

impl Default for HopDto {
    fn default() -> Self {
        Self {
            selection: None,
            hop_index: 0,
            node_id: Uuid::nil(),
            scheme: String::new(),
            endpoint: String::new(),
            via_endpoint: String::new(),
            server_name: String::new(),
            pinned_spki_sha256: String::new(),
            tunnel_credential: None,
            origin: NodeOrigin::Local,
            grant_id: None,
            proof: None,
        }
    }
}

impl fmt::Debug for HopDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopDto")
            .field(
                "selection_group_id",
                &self.selection.as_ref().and_then(Self::selection_group_id),
            )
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
            .field("origin", &self.origin)
            .field("grant_id", &self.grant_id)
            .field("proof", &self.proof.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// One target in the target pool, mirror of proto `TargetSpec`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetDto {
    pub host: String,
    pub port: u32,
    #[serde(default = "default_target_weight")]
    pub weight: u32,
    /// Inherit the route policy when omitted or null.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_policy: Option<DnsPolicy>,
    #[serde(default)]
    pub allow_private_lan: bool,
}

/// SSRF / admission guard, mirror of proto `GuardPolicy`.
/// Zero `max_concurrent_conns` / `max_concurrent_per_ip` means unset (proto semantics).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // proto GuardPolicy mirror, one field per flag
pub struct GuardDto {
    #[serde(default)]
    pub block_port_25: bool,
    #[serde(default)]
    pub block_ssrf_private: bool,
    #[serde(default)]
    pub src_allow_cidrs: Vec<String>,
    #[serde(default)]
    pub src_deny_cidrs: Vec<String>,
    #[serde(default)]
    pub require_tls: bool,
    #[serde(default)]
    pub block_plain_http: bool,
    #[serde(default)]
    pub peek_timeout_ms: u32,
    #[serde(default)]
    pub max_concurrent_conns: u32,
    #[serde(default)]
    pub max_concurrent_per_ip: u32,
    #[serde(default)]
    pub sni_whitelist: Vec<String>,
    #[serde(default)]
    pub sni_blacklist: Vec<String>,
    #[serde(default)]
    pub block_http_bittorrent: bool,
    #[serde(default)]
    pub reject_empty_sni: bool,
    #[serde(default)]
    pub allow_http_websocket: bool,
}

/// Rates are bits per second. An omitted directional override inherits
/// the symmetric rate, and zero explicitly disables that direction’s limit.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitDto {
    #[serde(default)]
    pub default_rate_bps: u64,
    #[serde(default)]
    pub burst_bytes: u64,
    #[serde(default)]
    pub max_conns: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_rejects_unknown_fields() {
        let ok = format!(
            r#"{{"hop_index":0,"node_id":"{}","scheme":"tls","endpoint":"h:1"}}"#,
            Uuid::nil()
        );
        assert!(serde_json::from_str::<HopDto>(&ok).is_ok());
        let mut value: serde_json::Value = serde_json::from_str(&ok).unwrap();
        value["scheme_kind"] = serde_json::json!("tls");
        assert!(serde_json::from_value::<HopDto>(value.clone()).is_err());
        let obj = value.as_object_mut().unwrap();
        obj.remove("scheme_kind");
        obj.remove("scheme");
        assert!(serde_json::from_value::<HopDto>(value).is_err());
        let bad = format!(
            r#"{{"hop_index":0,"node_id":"{}","scheme":"tls","endpoint":"h:1","credentail":"x"}}"#,
            Uuid::nil()
        );
        assert!(serde_json::from_str::<HopDto>(&bad).is_err());
    }

    #[test]
    fn target_rejects_unknown_fields() {
        assert!(
            serde_json::from_str::<TargetDto>(r#"{"host":"h","port":80,"weightt":2}"#).is_err()
        );
        assert!(serde_json::from_str::<TargetDto>(r#"{"host":"h","port":80}"#).is_ok());
    }

    #[test]
    fn guard_rejects_unknown_fields() {
        // A typo'd SSRF-guard key must be rejected, not silently dropped
        // with the guard left off.
        assert!(serde_json::from_str::<GuardDto>(r#"{"block_ssrf_privat":true}"#).is_err());
        assert!(serde_json::from_str::<GuardDto>(r#"{"block_ssrf_private":true}"#).is_ok());
    }

    #[test]
    fn rate_limit_rejects_unknown_fields() {
        assert!(serde_json::from_str::<RateLimitDto>(r#"{"speed_limit_bps":1}"#).is_err());
        assert!(serde_json::from_str::<RateLimitDto>(r#"{"default_rate_bps":1}"#).is_ok());
    }
}
