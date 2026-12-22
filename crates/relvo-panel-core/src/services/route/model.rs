//! Route persistence mapping: normalized input, persisted hop/guard
//! JSON shapes, and `route::Model -> RouteResponse`.
//!
//! Persisted guard settings are decoded once when `SeaORM` loads a route.
//! Every matcher stores its resolved listener range in the guard document.
//! The API also exposes the canonical matcher text for port rules.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::dto::enums::{
    CutoffMode, DnsPolicy, MatcherType, OutboundProxyProto, PortMapMode, Protocol, ProxyProtoMode,
    ResetCycle, TunnelDirection,
};
use crate::dto::route::{GuardDto, HopDto, RouteCreateRequest, TargetDto};
use crate::dto::route_parts::RateLimitDto;
use crate::entity::route;

/// Both snapshot construction and offline conversion must reject malformed
/// target pools before they can be projected or saved again.
pub fn stored_targets(value: Value, id: Uuid) -> Result<Vec<TargetDto>, crate::error::ApiError> {
    let invalid = || {
        crate::error::ApiError::internal(format!("invalid stored target_pool_json for route {id}"))
    };
    let targets: Vec<TargetDto> = serde_json::from_value(value).map_err(|_| invalid())?;
    if targets.is_empty()
        || targets.iter().any(|target| {
            !(1..=65_535).contains(&target.port)
                || target.weight == 0
                || !relvo_core::dns::valid_target_host(&target.host)
        })
    {
        return Err(invalid());
    }
    Ok(targets)
}

/// Normalized route input shared by create (from DTO) and update
/// (merged over the stored model). Service-private.
#[derive(Debug, Clone)]
pub struct RouteInput {
    pub workspace_id: Uuid,
    pub ingress_group_id: Option<Uuid>,
    pub pinned_ingress_node_id: Option<Uuid>,
    pub external_ref: Option<String>,
    pub metadata: Option<Value>,
    pub remark: String,
    pub tags: Vec<String>,
    pub sort_order: i32,
    pub protocol: Protocol,
    pub matcher_type: MatcherType,
    pub matcher_value: String,
    pub port_map_mode: PortMapMode,
    pub direction: TunnelDirection,
    pub hops: Vec<HopDto>,
    /// Assigned by the route policy only, never by an API request.
    pub(crate) shared_egress_group: Option<Uuid>,
    pub targets: Vec<TargetDto>,
    pub dns_policy: DnsPolicy,
    pub listen_ip_override: Option<String>,
    pub egress_bind_ip_override: Option<String>,
    pub tcp_idle_timeout_secs: Option<u32>,
    pub udp_idle_timeout_secs: Option<u32>,
    pub inbound_proxy_protocol: ProxyProtoMode,
    pub outbound_proxy_protocol: OutboundProxyProto,
    pub trusted_proxies: Vec<String>,
    pub guard: GuardDto,
    pub rate_limit: RateLimitDto,
    pub cutoff_mode_override: Option<CutoffMode>,
    pub multiplier_override_bps: Option<i32>,
    pub confirm_free_rate: bool,
    pub traffic_limit_bytes: Option<i64>,
    pub traffic_reset_cycle: ResetCycle,
    pub traffic_alert_pct: Option<i32>,
    pub bandwidth_up_bps: Option<i64>,
    pub bandwidth_down_bps: Option<i64>,
    pub max_concurrent_conns_override: Option<u32>,
    pub max_concurrent_per_ip_override: Option<u32>,
    pub expires_at: Option<DateTime<Utc>>,
    pub listen_port_start: u32,
    pub listen_port_end: u32,
    /// True when the caller explicitly supplied a new `expires_at`.
    pub expiry_explicit: bool,
}

#[must_use]
pub fn input_from_create(req: &RouteCreateRequest) -> RouteInput {
    RouteInput {
        workspace_id: req.workspace_id,
        ingress_group_id: req.ingress_group_id,
        pinned_ingress_node_id: req.pinned_ingress_node_id,
        external_ref: req.external_ref.clone(),
        metadata: req.metadata.clone(),
        remark: req.remark.clone(),
        tags: req.tags.clone(),
        sort_order: req.sort_order,
        protocol: req.protocol,
        matcher_type: req.matcher_type,
        matcher_value: req.matcher_value.clone(),
        port_map_mode: req.port_map_mode,
        direction: req.direction,
        hops: req.hops.clone(),
        shared_egress_group: None,
        targets: req.targets.clone(),
        dns_policy: req.dns_policy,
        listen_ip_override: req.listen_ip_override.clone(),
        egress_bind_ip_override: req.egress_bind_ip_override.clone(),
        tcp_idle_timeout_secs: req.tcp_idle_timeout_secs,
        udp_idle_timeout_secs: req.udp_idle_timeout_secs,
        inbound_proxy_protocol: req.inbound_proxy_protocol,
        outbound_proxy_protocol: req.outbound_proxy_protocol,
        trusted_proxies: req.trusted_proxies.clone(),
        guard: req.guard.clone(),
        rate_limit: req.rate_limit.clone(),
        cutoff_mode_override: req.cutoff_mode_override,
        multiplier_override_bps: req.multiplier_override_bps,
        confirm_free_rate: req.confirm_free_rate,
        traffic_limit_bytes: req.traffic_limit_bytes,
        traffic_reset_cycle: req.traffic_reset_cycle,
        traffic_alert_pct: req.traffic_alert_pct,
        bandwidth_up_bps: req.bandwidth_up_bps,
        bandwidth_down_bps: req.bandwidth_down_bps,
        max_concurrent_conns_override: req.max_concurrent_conns_override,
        max_concurrent_per_ip_override: req.max_concurrent_per_ip_override,
        expires_at: req.expires_at,
        listen_port_start: req.listen_port_start,
        listen_port_end: req.listen_port_end,
        expiry_explicit: req.expires_at.is_some(),
    }
}

/// Inspect persisted guards without decoding the entire route table into
/// memory. Never synthesize a guard for an unreadable configuration.
pub async fn check_stored_guards(db: &sea_orm::DatabaseConnection) -> Result<(), sea_orm::DbErr> {
    use futures_util::TryStreamExt;
    use sea_orm::{Statement, StreamTrait};
    let query = Statement::from_string(
        db.get_database_backend(),
        "SELECT id, guard_policy_json FROM route",
    );
    let mut rows = db.stream_raw(query).await?;
    while let Some(row) = rows.try_next().await? {
        if row
            .try_get::<PersistedGuard>("", "guard_policy_json")
            .is_err()
        {
            let id: Uuid = row.try_get("", "id")?;
            return Err(sea_orm::DbErr::Custom(format!(
                "invalid guard_policy_json for route {id}"
            )));
        }
    }
    Ok(())
}

/// Set only by the owner of an external assignment, never by route DTOs.
/// The local reporter stays bound when the listener is released.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalReservation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_id: Option<Uuid>,
    pub reporter: Uuid,
    pub released: bool,
}

/// Internal `guard_policy_json` shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, sea_orm::FromJsonQueryResult)]
#[serde(try_from = "StoredGuard")]
pub struct PersistedGuard {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) external_reservation: Option<ExternalReservation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) shared_egress_group: Option<Uuid>,
    pub guard: GuardDto,
    pub trusted_proxies: Vec<String>,
    pub rate_limit: RateLimitDto,
    pub listen_port_start: u32,
    pub listen_port_end: u32,
}

// API input may request allocation. The persisted document must already
// describe a complete, ordered range before any read or projection.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGuard {
    external_reservation: Option<ExternalReservation>,
    shared_egress_group: Option<Uuid>,
    #[serde(default)]
    guard: GuardDto,
    #[serde(default)]
    trusted_proxies: Vec<String>,
    #[serde(default)]
    rate_limit: RateLimitDto,
    listen_port_start: std::num::NonZeroU16,
    listen_port_end: std::num::NonZeroU16,
}

impl TryFrom<StoredGuard> for PersistedGuard {
    type Error = &'static str;

    fn try_from(stored: StoredGuard) -> Result<Self, Self::Error> {
        if stored.listen_port_start > stored.listen_port_end {
            return Err("invalid stored listener range");
        }
        Ok(Self {
            external_reservation: stored.external_reservation,
            shared_egress_group: stored.shared_egress_group,
            guard: stored.guard,
            trusted_proxies: stored.trusted_proxies,
            rate_limit: stored.rate_limit,
            listen_port_start: u32::from(stored.listen_port_start.get()),
            listen_port_end: u32::from(stored.listen_port_end.get()),
        })
    }
}

#[must_use]
pub fn persisted_guard(
    guard: &GuardDto,
    trusted_proxies: &[String],
    rate_limit: &RateLimitDto,
    listen_port_start: u32,
    listen_port_end: u32,
) -> PersistedGuard {
    PersistedGuard {
        external_reservation: None,
        shared_egress_group: None,
        guard: guard.clone(),
        trusted_proxies: trusted_proxies.to_vec(),
        rate_limit: rate_limit.clone(),
        listen_port_start,
        listen_port_end,
    }
}

/// Parse `"8080"` or `"8000-8009"`; `None` when malformed.
#[must_use]
pub fn parse_port_range(value: &str) -> Option<(u32, u32)> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    if let Some((a, b)) = text.split_once('-') {
        let start: u32 = a.trim().parse().ok()?;
        let end: u32 = b.trim().parse().ok()?;
        Some((start, end))
    } else {
        let port: u32 = text.parse().ok()?;
        Some((port, port))
    }
}

/// Resolved listener range for both port and TLS SNI matchers.
#[must_use]
pub fn route_ports(model: &route::Model) -> (u32, u32) {
    let persisted = &model.guard_policy_json;
    (persisted.listen_port_start, persisted.listen_port_end)
}

#[must_use]
pub fn expanded_ports(start: u32, end: u32) -> i64 {
    if end < start || start == 0 {
        0
    } else {
        i64::from(end - start) + 1
    }
}

/// Build the stored `matcher_value` for a validated input.
#[must_use]
pub fn canonical_matcher_value(input: &RouteInput) -> String {
    match input.matcher_type {
        MatcherType::Port => {
            if input.listen_port_start == input.listen_port_end {
                input.listen_port_start.to_string()
            } else {
                format!("{}-{}", input.listen_port_start, input.listen_port_end)
            }
        }
        MatcherType::TlsSni => input.matcher_value.trim().to_owned(),
    }
}
