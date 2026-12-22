//! Route DTOs (consumer: `routes/routes.rs` CRUD, batch, actions).
//!
//! Mirrors `ROUTE` and the protobuf `RuleSpec` fields without dedicated
//! columns (`listen_port_start/end`). Nested hop/target/guard/rate
//! shapes mirror proto `HopSpec`/`TargetSpec`/`GuardPolicy`/
//! `RateLimitSpec`; `pro_extensions` maps are proto-only and excluded.
//!
//! Secret handling: a hop's `tunnel_credential` and federation `proof`
//! are accepted on input but never serialized back out (`skip_serializing`)
//! and are redacted in `Debug`. REST embeds them as hex strings, mirroring
//! the proto 64-char lowercase-hex SPKI pin convention.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::{
    BatchMode, CutoffMode, DnsPolicy, MatcherType, OutboundProxyProto, PortMapMode, Protocol,
    ProxyProtoMode, ResetCycle, RouteLifecycleState, SyncState, TunnelDirection,
};

use crate::error::ApiErrorBody;

pub use super::route_parts::{GuardDto, HopDto, RateLimitDto, TargetDto};

/// Dry-run admission result. No port is reserved and no configuration
/// generation is published. Only authorized node administrators see IDs.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RoutePreviewResponse {
    pub hop_count: usize,
    pub max_hops: u8,
    pub affected_node_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected_node_ids: Option<Vec<Uuid>>,
    pub listen_port_start: u32,
    pub listen_port_end: u32,
}

/// Route creation body, blueprint §5 `ROUTE` plus proto listen-port range.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteCreateRequest {
    /// Required when this request explicitly sets the multiplier to zero.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirm_free_rate: bool,
    pub workspace_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_group_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ingress_node_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub sort_order: i32,
    pub protocol: Protocol,
    pub matcher_type: MatcherType,
    pub matcher_value: String,
    #[serde(default)]
    pub port_map_mode: PortMapMode,
    #[serde(default)]
    pub direction: TunnelDirection,
    #[serde(default)]
    pub hops: Vec<HopDto>,
    pub targets: Vec<TargetDto>,
    #[serde(default)]
    pub dns_policy: DnsPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_ip_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_bind_ip_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_idle_timeout_secs: Option<u32>,
    #[serde(default)]
    pub inbound_proxy_protocol: ProxyProtoMode,
    #[serde(default)]
    pub outbound_proxy_protocol: OutboundProxyProto,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub guard: GuardDto,
    #[serde(default)]
    pub rate_limit: RateLimitDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff_mode_override: Option<CutoffMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplier_override_bps: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_limit_bytes: Option<i64>,
    #[serde(default)]
    pub traffic_reset_cycle: ResetCycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_alert_pct: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_up_bps: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_down_bps: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_conns_override: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_per_ip_override: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub listen_port_start: u32,
    #[serde(default)]
    pub listen_port_end: u32,
}

/// Route update body: every field optional; `workspace_id` is immutable
/// and therefore absent by design. Omission preserves a value, while
/// explicit null clears a nullable field.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[allow(clippy::option_option)] // omitted, clear, or replace
pub struct RouteUpdateRequest {
    /// Required when this request explicitly sets the multiplier to zero.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirm_free_rate: bool,
    /// If supplied, reject an edit based on stale configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_config_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_group_id: Option<Uuid>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub pinned_ingress_node_id: Option<Option<Uuid>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_ref: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata: Option<Option<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher_type: Option<MatcherType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_map_mode: Option<PortMapMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<TunnelDirection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hops: Option<Vec<HopDto>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<TargetDto>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_policy: Option<DnsPolicy>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub listen_ip_override: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub egress_bind_ip_override: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub tcp_idle_timeout_secs: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub udp_idle_timeout_secs: Option<Option<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_proxy_protocol: Option<ProxyProtoMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_proxy_protocol: Option<OutboundProxyProto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_proxies: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitDto>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub cutoff_mode_override: Option<Option<CutoffMode>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub multiplier_override_bps: Option<Option<i32>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub traffic_limit_bytes: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_reset_cycle: Option<ResetCycle>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub traffic_alert_pct: Option<Option<i32>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub bandwidth_up_bps: Option<Option<i64>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub bandwidth_down_bps: Option<Option<i64>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_concurrent_conns_override: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_concurrent_per_ip_override: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "super::ops::de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<Option<DateTime<Utc>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port_end: Option<u32>,
}

/// Restrictions in addition to the caller's own permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RouteManagement {
    /// The path requires unavailable capabilities. Pause, delete, extension
    /// and accounting operations retain their usual lifecycle checks.
    Unavailable,
    /// Only the owning service can change this assignment.
    Managed,
    /// The owner released the listener. Only explicit deletion is permitted.
    Released,
}

/// Route view, blueprint §5 `ROUTE`. Hop secrets are never emitted
/// (see `HopDto`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteResponse {
    /// Omitted for ordinary routes. Hidden plans have empty hops and targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(inline)]
    pub management: Option<RouteManagement>,
    /// Resolved after route authorization on paginated lists. Never an editable field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ingress_public_addrs: Vec<String>,
    /// Opaque revision of editable fields, independent of traffic counters.
    #[serde(default)]
    pub config_revision: String,
    pub id: Uuid,
    pub workspace_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_group_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ingress_node_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    pub remark: String,
    pub tags: Vec<String>,
    pub sort_order: i32,
    pub lifecycle_state: RouteLifecycleState,
    pub protocol: Protocol,
    pub matcher_type: MatcherType,
    pub matcher_value: String,
    pub port_map_mode: PortMapMode,
    pub direction: TunnelDirection,
    pub hops: Vec<HopDto>,
    pub targets: Vec<TargetDto>,
    pub dns_policy: DnsPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_ip_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_bind_ip_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_idle_timeout_secs: Option<u32>,
    pub inbound_proxy_protocol: ProxyProtoMode,
    pub outbound_proxy_protocol: OutboundProxyProto,
    pub trusted_proxies: Vec<String>,
    pub guard: GuardDto,
    pub rate_limit: RateLimitDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff_mode_override: Option<CutoffMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplier_override_bps: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_limit_bytes: Option<i64>,
    pub traffic_used_bytes: i64,
    pub traffic_reset_cycle: ResetCycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_reset_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_alert_pct: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_up_bps: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_down_bps: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_conns_override: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_per_ip_override: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub listen_port_start: u32,
    pub listen_port_end: u32,
}

/// Per-node sync status, blueprint §5 `ROUTE_NODE_STATUS` plus the proto
/// report's `actual_listen_port`. The proto `ErrorDetail` is folded into
/// `last_error`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteNodeStatusResponse {
    pub route_id: Uuid,
    pub node_id: Uuid,
    pub state: SyncState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Current generation required by the panel.
    pub desired_version: u64,
    /// Generation of the last report, including an unsuccessful one.
    pub reported_version: u64,
    /// Last generation the node actually activated. Zero until first success.
    pub applied_version: u64,
    /// Current editable configuration, independent of transfer counters.
    pub config_revision: String,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_listen_port: Option<u32>,
}

/// Atomic traffic-counter adjustment (`POST /routes/{id}/traffic/adjust`).
/// Shape is an `[INFERENCE]` frozen here; blueprint §12.1 pins only the
/// action name. At least one field must be set (service-validated).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficAdjustRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_used: Option<bool>,
}

/// Expiry extension (`POST /routes/{id}/extend`). `[INFERENCE]` shape.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteExtendRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extend_days: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Batch route creation body (`POST /routes/batch`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchRoutesRequest {
    pub mode: BatchMode,
    pub items: Vec<RouteCreateRequest>,
}

/// Per-item outcome of a batch request. `[INFERENCE]` field names.
/// Failures carry the frozen error envelope (`ApiErrorBody`) so
/// per-item errors reuse the same shape as top-level errors and can
/// never smuggle raw internal error text.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchRouteItemResult {
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<Uuid>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
}

/// Batch route creation result with per-item outcomes.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchRoutesResponse {
    pub mode: BatchMode,
    pub results: Vec<BatchRouteItemResult>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route_create_json() -> String {
        format!(
            r#"{{
            "workspace_id":"{ws}",
            "protocol":"tcp_udp",
            "matcher_type":"port",
            "matcher_value":"8443",
            "targets":[{{"host":"127.0.0.1","port":80}}],
            "hops":[{{"hop_index":0,"node_id":"{node}",
                      "scheme":"tls","endpoint":"203.0.113.10:8443",
                      "tunnel_credential":"deadbeefcafe"}}]
        }}"#,
            ws = Uuid::nil(),
            node = Uuid::nil()
        )
    }

    #[test]
    fn route_create_round_trip_defaults() {
        let req: RouteCreateRequest =
            serde_json::from_str(&route_create_json()).expect("deserialize");
        assert_eq!(req.protocol, Protocol::TcpUdp);
        assert_eq!(req.direction, TunnelDirection::Forward);
        assert_eq!(req.port_map_mode, PortMapMode::OneToOne);
        assert_eq!(req.dns_policy, DnsPolicy::PreferV4);
        assert_eq!(req.traffic_reset_cycle, ResetCycle::None);
        assert_eq!(req.targets[0].weight, 1);
        assert_eq!(
            req.hops[0]
                .tunnel_credential
                .as_ref()
                .expect("cred")
                .expose(),
            "deadbeefcafe"
        );
    }

    #[test]
    fn hop_secret_never_serialized_or_debugged() {
        let mut req: RouteCreateRequest = serde_json::from_str(&route_create_json()).expect("de");
        let json = serde_json::to_string(&req).expect("ser");
        assert!(!json.contains("deadbeefcafe"), "{json}");
        assert!(!json.contains("tunnel_credential"), "{json}");
        let group = Uuid::new_v4();
        req.hops[0].selection = Some(serde_json::json!({
            "group_id": group,
            "metadata": "never-log-selection-values"
        }));
        let rendered = format!("{:?}", req.hops[0]);
        assert!(rendered.contains(&group.to_string()));
        assert!(!rendered.contains("never-log-selection-values"));
        assert!(!rendered.contains("deadbeefcafe"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn route_create_rejects_unknown_fields() {
        let mut bad: Value = serde_json::from_str(&route_create_json()).expect("valid");
        bad.as_object_mut()
            .expect("obj")
            .insert("unknown_flag".into(), Value::Bool(true));
        assert!(serde_json::from_value::<RouteCreateRequest>(bad).is_err());
    }

    #[test]
    fn route_response_round_trip() {
        let route = RouteResponse {
            management: None,
            ingress_public_addrs: vec!["access.example".into()],
            config_revision: String::new(),
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            ingress_group_id: None,
            pinned_ingress_node_id: None,
            external_ref: None,
            metadata: None,
            remark: String::new(),
            tags: vec!["edge".to_string()],
            sort_order: 0,
            lifecycle_state: RouteLifecycleState::Active,
            protocol: Protocol::Tcp,
            matcher_type: MatcherType::Port,
            matcher_value: "8443".to_string(),
            port_map_mode: PortMapMode::OneToOne,
            direction: TunnelDirection::Forward,
            hops: Vec::new(),
            targets: vec![TargetDto {
                host: "127.0.0.1".to_string(),
                port: 80,
                weight: 1,
                dns_policy: None,
                allow_private_lan: false,
            }],
            dns_policy: DnsPolicy::PreferV4,
            listen_ip_override: None,
            egress_bind_ip_override: None,
            tcp_idle_timeout_secs: None,
            udp_idle_timeout_secs: None,
            inbound_proxy_protocol: ProxyProtoMode::Off,
            outbound_proxy_protocol: OutboundProxyProto::Off,
            trusted_proxies: Vec::new(),
            guard: GuardDto::default(),
            rate_limit: RateLimitDto::default(),
            cutoff_mode_override: None,
            multiplier_override_bps: None,
            traffic_limit_bytes: None,
            traffic_used_bytes: 123,
            traffic_reset_cycle: ResetCycle::Monthly,
            traffic_reset_at: None,
            traffic_alert_pct: Some(80),
            bandwidth_up_bps: None,
            bandwidth_down_bps: None,
            max_concurrent_conns_override: None,
            max_concurrent_per_ip_override: None,
            expires_at: None,
            listen_port_start: 8443,
            listen_port_end: 8443,
        };
        let json = serde_json::to_string(&route).expect("ser");
        assert!(json.contains("\"lifecycle_state\":\"active\""), "{json}");
        assert!(json.contains("\"traffic_used_bytes\":123"), "{json}");
        let back: RouteResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.lifecycle_state, RouteLifecycleState::Active);
        assert_eq!(back.traffic_used_bytes, 123);
    }

    #[test]
    fn route_node_status_round_trip() {
        let status = RouteNodeStatusResponse {
            route_id: Uuid::nil(),
            node_id: Uuid::nil(),
            state: SyncState::Synced,
            last_error: None,
            desired_version: 9,
            reported_version: 9,
            config_revision: "config".into(),
            applied_version: 9,
            updated_at: DateTime::from_timestamp(1_700_000_000, 0).expect("ts"),
            actual_listen_port: Some(8443),
        };
        let json = serde_json::to_string(&status).expect("ser");
        assert!(json.contains("\"state\":\"synced\""), "{json}");
        let back: RouteNodeStatusResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.applied_version, 9);
    }

    #[test]
    fn batch_round_trip() {
        let req_text = format!(
            r#"{{"mode":"best_effort","items":[{}]}}"#,
            route_create_json()
        );
        let req: BatchRoutesRequest = serde_json::from_str(&req_text).expect("de");
        assert_eq!(req.mode, BatchMode::BestEffort);
        assert_eq!(req.items.len(), 1);

        let resp = BatchRoutesResponse {
            mode: BatchMode::Atomic,
            results: vec![
                BatchRouteItemResult {
                    index: 0,
                    route_id: Some(Uuid::nil()),
                    ok: true,
                    error: None,
                },
                BatchRouteItemResult {
                    index: 1,
                    route_id: None,
                    ok: false,
                    error: Some(ApiErrorBody {
                        code: crate::error::ErrorCode::ValidationFailed,
                        message: "invalid matcher".to_string(),
                        params: std::collections::HashMap::new(),
                        request_id: "req-batch-1".to_string(),
                    }),
                },
            ],
        };
        let json = serde_json::to_string(&resp).expect("ser");
        assert!(json.contains("\"code\":\"VALIDATION_FAILED\""), "{json}");
        let back: BatchRoutesResponse = serde_json::from_str(&json).expect("de");
        assert!(back.results[0].ok);
        assert_eq!(
            back.results[1].error.as_ref().expect("error").message,
            "invalid matcher"
        );
    }

    #[test]
    fn adjust_and_extend_requests_strict() {
        let adj: TrafficAdjustRequest = serde_json::from_str(r#"{"delta_bytes":100}"#).expect("de");
        assert_eq!(adj.delta_bytes, Some(100));
        assert!(serde_json::from_str::<TrafficAdjustRequest>(r#"{"delta":1}"#).is_err());

        let ext: RouteExtendRequest = serde_json::from_str(r#"{"extend_days":30}"#).expect("de");
        assert_eq!(ext.extend_days, Some(30));
    }

    #[test]
    fn guard_and_rate_defaults() {
        let guard: GuardDto = serde_json::from_str("{}").expect("de");
        assert!(!guard.block_port_25);
        assert_eq!(guard.src_allow_cidrs.len(), 0);
        let rate: RateLimitDto = serde_json::from_str("{}").expect("de");
        assert_eq!(rate.default_rate_bps, 0);
    }
}
