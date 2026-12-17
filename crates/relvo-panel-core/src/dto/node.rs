//! Node, node-group and enroll-token DTOs (consumer: `routes/nodes.rs`,
//! `routes/node_groups.rs`).
//!
//! `min_retained_seq_id` is internal watermark bookkeeping and is
//! deliberately excluded from the REST surface. `billing_timezone` is a
//! per-node entity field (IANA name string); it is not `AppState` config.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::{
    NodeBillingDirection, NodeGroupBillingDirection, NodeGroupMultiplierMode, NodeGroupRole,
    NodeOrigin, NodeStatus, OverLimitAction,
};
use super::secret::SecretString;

fn default_billing_reset_day() -> i32 {
    1
}

fn default_billing_timezone() -> String {
    "UTC".to_string()
}

fn default_overhead_factor_bps() -> i32 {
    10_000
}

fn default_weight() -> i32 {
    100
}

/// Node creation body, blueprint §5 `NODE` (server-managed `status`,
/// `config_version` and `min_retained_seq_id` are not settable here).
///
/// `origin` / `peer_grant_id` are accepted for shape completeness but
/// the service MUST server-assign/override them on community create:
/// a locally created node is always `origin = local` with no peer
/// grant. `peer` origin nodes arrive via the M4 federation flow, never
/// via this endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeCreateRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<NodeOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_grant_id: Option<Uuid>,
    #[serde(default)]
    pub port_pool_spec: String,
    #[serde(default)]
    pub reserved_ports: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_port_map: Option<Value>,
    pub listen_ips: Value,
    pub public_addrs: Value,
    pub tunnel_endpoint: Value,
    pub ed25519_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_traffic_limit_bytes: Option<i64>,
    #[serde(default = "default_billing_reset_day")]
    pub billing_reset_day: i32,
    #[serde(default = "default_billing_timezone")]
    pub billing_timezone: String,
    pub node_billing_direction: NodeBillingDirection,
    pub over_limit_action: OverLimitAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_offline_secs: Option<i32>,
}

/// Omit fields to keep their current values. An explicit null clears
/// the traffic limit, NAT map, provider, expiration or offline timeout.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[allow(clippy::option_option)] // omitted, clear, or replace
pub struct NodeUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<NodeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_pool_spec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_ports: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub nat_port_map: Option<Option<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_ips: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_addrs: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_endpoint: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_pubkey: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub monthly_traffic_limit_bytes: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_reset_day: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_billing_direction: Option<NodeBillingDirection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over_limit_action: Option<OverLimitAction>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub provider: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<Option<DateTime<Utc>>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_offline_secs: Option<Option<i32>>,
}

/// Node view, blueprint §5 `NODE` minus the internal watermark.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeResponse {
    pub id: Uuid,
    pub origin: NodeOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_grant_id: Option<Uuid>,
    pub name: String,
    pub status: NodeStatus,
    pub port_pool_spec: String,
    pub reserved_ports: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_port_map: Option<Value>,
    pub listen_ips: Value,
    pub public_addrs: Value,
    pub tunnel_endpoint: Value,
    pub ed25519_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_traffic_limit_bytes: Option<i64>,
    pub billing_reset_day: i32,
    pub billing_timezone: String,
    pub node_billing_direction: NodeBillingDirection,
    pub over_limit_action: OverLimitAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_offline_secs: Option<i32>,
    pub config_version: u64,
}

/// Node drain action body: empty.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeDrainRequest {}

/// Node-group creation body, blueprint §5 `NODE_GROUP`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupCreateRequest {
    pub name: String,
    pub role: NodeGroupRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_addrs: Option<Value>,
    pub billing_direction: NodeGroupBillingDirection,
    pub multiplier_mode: NodeGroupMultiplierMode,
    pub multiplier_bps: i32,
    #[serde(default = "default_overhead_factor_bps")]
    pub overhead_factor_bps: i32,
    #[serde(default)]
    pub allow_private_targets: bool,
}

/// Node-group update body: every field optional.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<NodeGroupRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_addrs: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_direction: Option<NodeGroupBillingDirection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplier_mode: Option<NodeGroupMultiplierMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplier_bps: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overhead_factor_bps: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private_targets: Option<bool>,
}

/// Node-group view, blueprint §5 `NODE_GROUP`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupResponse {
    pub id: Uuid,
    pub name: String,
    pub role: NodeGroupRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_addrs: Option<Value>,
    pub billing_direction: NodeGroupBillingDirection,
    pub multiplier_mode: NodeGroupMultiplierMode,
    pub multiplier_bps: i32,
    pub overhead_factor_bps: i32,
    pub allow_private_targets: bool,
}

/// One group membership row, blueprint §5 `NODE_GROUP_MEMBER`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupMemberDto {
    pub group_id: Uuid,
    pub node_id: Uuid,
    #[serde(default = "default_weight")]
    pub weight: i32,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub is_backup: bool,
}

/// Replace-all membership body for a group.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupMembersRequest {
    pub members: Vec<NodeGroupMemberDto>,
}

/// Enroll-token creation body. Omitted `ttl_secs` means the service
/// default (15 minutes, one-time use).
///
/// `docs/protocol.md` pins the enroll-token TTL at 15 minutes: the
/// service MUST clamp (or ignore) any client-supplied `ttl_secs` to
/// at most 900 seconds; values above the pin must never extend the
/// token lifetime.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollTokenCreateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u32>,
}

/// The token is shown once and entered separately at the terminal prompt.
/// The command contains the private panel base path. Redact both fields.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollTokenResponse {
    pub token: SecretString,
    pub expires_at: DateTime<Utc>,
    pub install_command: SecretString,
}

impl fmt::Debug for EnrollTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollTokenResponse")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("install_command", &"[REDACTED]")
            .finish()
    }
}

/// Agent enrollment request (`POST /enroll`, protocol.md §4). `token` is
/// inbound-only and never re-serialized.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    #[serde(skip_serializing)]
    pub token: SecretString,
    pub ed25519_pubkey: String,
    pub csr_pem: String,
}

impl fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("token", &"[REDACTED]")
            .field("ed25519_pubkey", &self.ed25519_pubkey)
            .field("csr_pem", &self.csr_pem)
            .finish()
    }
}

/// Agent enrollment result: issued certificate material (protocol.md §4).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollResponse {
    /// Optional signed, node-scoped grant. Renewed on the mTLS control link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_grant: Option<String>,
    pub node_id: Uuid,
    pub cert_pem: String,
    pub ca_bundle_pem: String,
    pub agent_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Node telemetry mirror of proto `NodeMetrics`
/// (`proto/relvo/v1/telemetry.proto`). `collected_at` is the REST
/// RFC3339 form of proto `collected_at_unix`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeMetricsResponse {
    pub node_id: Uuid,
    pub collected_at: DateTime<Utc>,
    pub cpu_pct: f32,
    pub mem_used_bytes: u64,
    pub mem_total_bytes: u64,
    pub load_1m: f32,
    pub active_tcp_conns: u32,
    pub active_udp_sessions: u32,
    pub nic_rx_bps: u64,
    pub nic_tx_bps: u64,
    pub nic_rx_bytes_total: u64,
    pub nic_tx_bytes_total: u64,
    pub agent_version: String,
    pub uptime_secs: u64,
    pub fd_used: u64,
    pub fd_limit: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_create_json() -> String {
        r#"{
            "name":"edge-1",
            "listen_ips":["203.0.113.10"],
            "public_addrs":["edge.example.com"],
            "tunnel_endpoint":{"addr":"203.0.113.10","port":8443},
            "ed25519_pubkey":"AAAAC3NzaC1lZDI1NTE5AAAA",
            "node_billing_direction":"nic_tx_only",
            "over_limit_action":"drain"
        }"#
        .to_string()
    }

    #[test]
    fn node_create_defaults() {
        let req: NodeCreateRequest =
            serde_json::from_str(&node_create_json()).expect("deserialize");
        assert_eq!(req.billing_reset_day, 1);
        assert_eq!(req.billing_timezone, "UTC");
    }

    #[test]
    fn node_create_rejects_unknown_fields() {
        let mut bad: serde_json::Value = serde_json::from_str(&node_create_json()).expect("valid");
        bad.as_object_mut()
            .expect("obj")
            .insert("min_retained_seq_id".into(), serde_json::json!(7));
        assert!(serde_json::from_value::<NodeCreateRequest>(bad).is_err());
    }

    #[test]
    fn node_response_round_trip_excludes_watermark() {
        let node = NodeResponse {
            id: Uuid::nil(),
            origin: NodeOrigin::Local,
            peer_grant_id: None,
            name: "edge-1".to_string(),
            status: NodeStatus::Online,
            port_pool_spec: "20000-29999".to_string(),
            reserved_ports: String::new(),
            nat_port_map: None,
            listen_ips: serde_json::json!(["203.0.113.10"]),
            public_addrs: serde_json::json!(["edge.example.com"]),
            tunnel_endpoint: serde_json::json!({"port": 8443}),
            ed25519_pubkey: "pk".to_string(),
            monthly_traffic_limit_bytes: Some(1_000_000),
            billing_reset_day: 1,
            billing_timezone: "Asia/Shanghai".to_string(),
            node_billing_direction: NodeBillingDirection::NicTxOnly,
            over_limit_action: OverLimitAction::Drain,
            provider: None,
            expires_at: None,
            max_offline_secs: None,
            config_version: 3,
        };
        let json = serde_json::to_string(&node).expect("ser");
        assert!(!json.contains("min_retained_seq_id"), "{json}");
        assert!(json.contains("\"online\""), "{json}");
        let back: NodeResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.config_version, 3);
        assert_eq!(back.status, NodeStatus::Online);
        assert_eq!(back.node_billing_direction, NodeBillingDirection::NicTxOnly);
    }

    #[test]
    fn node_update_all_optional() {
        let req: NodeUpdateRequest = serde_json::from_str(r#"{"status":"drain"}"#).expect("de");
        assert_eq!(req.status, Some(NodeStatus::Drain));
        assert!(req.name.is_none());
    }

    #[test]
    fn node_group_defaults_and_round_trip() {
        let req: NodeGroupCreateRequest = serde_json::from_str(
            r#"{"name":"g1","role":"ingress","billing_direction":"both_sum",
                "multiplier_mode":"ingress_only","multiplier_bps":10000}"#,
        )
        .expect("de");
        assert_eq!(req.overhead_factor_bps, 10_000);
        assert!(!req.allow_private_targets);

        let group = NodeGroupResponse {
            id: Uuid::nil(),
            name: "g1".to_string(),
            role: NodeGroupRole::Ingress,
            public_addrs: None,
            billing_direction: NodeGroupBillingDirection::BothSum,
            multiplier_mode: NodeGroupMultiplierMode::IngressOnly,
            multiplier_bps: 10_000,
            overhead_factor_bps: 10_000,
            allow_private_targets: false,
        };
        let back: NodeGroupResponse =
            serde_json::from_str(&serde_json::to_string(&group).expect("ser")).expect("de");
        assert_eq!(back.multiplier_bps, 10_000);
    }

    #[test]
    fn member_defaults() {
        let member: NodeGroupMemberDto = serde_json::from_str(&format!(
            r#"{{"group_id":"{}","node_id":"{}"}}"#,
            Uuid::nil(),
            Uuid::nil()
        ))
        .expect("de");
        assert_eq!(member.weight, 100);
        assert_eq!(member.priority, 0);
        assert!(!member.is_backup);
    }

    #[test]
    fn member_rejects_unknown_fields() {
        let bad = format!(
            r#"{{"group_id":"{}","node_id":"{}","weigth":50}}"#,
            Uuid::nil(),
            Uuid::nil()
        );
        assert!(serde_json::from_str::<NodeGroupMemberDto>(&bad).is_err());
        // Nested inside the members request the same typo is rejected.
        let bad_req = format!(r#"{{"members":[{bad}]}}"#);
        assert!(serde_json::from_str::<NodeGroupMembersRequest>(&bad_req).is_err());
    }

    #[test]
    fn enroll_token_response_serializes_once_but_debug_redacts() {
        let resp = EnrollTokenResponse {
            token: SecretString::new("enroll-secret-token"),
            expires_at: DateTime::from_timestamp(1_700_000_000, 0).expect("ts"),
            install_command: SecretString::new("curl https://x/install?token=enroll-secret-token"),
        };
        let json = serde_json::to_string(&resp).expect("ser");
        assert!(json.contains("enroll-secret-token"), "{json}");
        let rendered = format!("{resp:?}");
        assert!(!rendered.contains("enroll-secret-token"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"));
        let back: EnrollTokenResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.token.expose(), "enroll-secret-token");
    }

    #[test]
    fn enroll_request_token_inbound_only() {
        let req: EnrollRequest = serde_json::from_str(
            r#"{"token":"one-time","ed25519_pubkey":"pk","csr_pem":"-----BEGIN PKCS10-----"}"#,
        )
        .expect("de");
        let json = serde_json::to_string(&req).expect("ser");
        assert!(!json.contains("one-time"), "{json}");
        assert!(!format!("{req:?}").contains("one-time"));
    }

    #[test]
    fn node_metrics_round_trip() {
        let metrics = NodeMetricsResponse {
            node_id: Uuid::nil(),
            collected_at: DateTime::from_timestamp(1_700_000_000, 0).expect("ts"),
            cpu_pct: 12.5,
            mem_used_bytes: 10,
            mem_total_bytes: 20,
            load_1m: 0.5,
            active_tcp_conns: 3,
            active_udp_sessions: 1,
            nic_rx_bps: 100,
            nic_tx_bps: 200,
            nic_rx_bytes_total: 1000,
            nic_tx_bytes_total: 2000,
            agent_version: "0.1.0".to_string(),
            uptime_secs: 99,
            fd_used: 7,
            fd_limit: 1024,
        };
        let json = serde_json::to_string(&metrics).expect("ser");
        assert!(json.contains("2023-11-14T22:13:20Z"), "{json}");
        let back: NodeMetricsResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.nic_tx_bytes_total, 2000);
    }
}
