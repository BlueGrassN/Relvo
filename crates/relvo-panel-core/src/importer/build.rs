//! DTO construction and outcome assembly for the importer: direct
//! one-target routes with service defaults, plus intra-file duplicate
//! rejection.

use std::net::IpAddr;

use serde_json::json;

use super::common::{ItemFailure, err_item, target_allow_private};
use super::{
    ImportContext, ImportFormat, ImportItemReport, ImportOutcome, ImportReport, ImportWarning,
};
use crate::dto::{
    DnsPolicy, GuardDto, MatcherType, OutboundProxyProto, PortMapMode, Protocol, ProxyProtoMode,
    RateLimitDto, ResetCycle, RouteCreateRequest, TargetDto, TunnelDirection,
};
use crate::error::{ApiErrorBody, ErrorCode};
use crate::services::route::ports::{WILDCARD_IP, ip_overlap, proto_overlap};
/// Normalized per-item seed before DTO construction.
pub(crate) struct RouteSeed {
    pub remark: String,
    pub protocol: Protocol,
    pub listen_ip_override: Option<String>,
    pub listen_port: u32,
    pub target_host: String,
    pub target_port: u32,
    pub external_ref: String,
    pub source_index: usize,
    pub tags: Vec<String>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub traffic_limit_bytes: Option<i64>,
    pub bandwidth_up_bps: Option<i64>,
    pub bandwidth_down_bps: Option<i64>,
}

/// Build the DTO for one accepted item. Direct forwarding only:
/// no hops, one-to-one port mapping, service defaults elsewhere.
pub(crate) fn build_route(
    ctx: &ImportContext,
    format: ImportFormat,
    seed: RouteSeed,
) -> RouteCreateRequest {
    RouteCreateRequest {
        workspace_id: ctx.workspace_id,
        ingress_group_id: ctx.ingress_group_id,
        pinned_ingress_node_id: ctx.pinned_ingress_node_id,
        external_ref: Some(seed.external_ref.clone()),
        metadata: Some(json!({"source_format": format.id(), "source_index": seed.source_index})),
        remark: seed.remark,
        tags: seed.tags,
        sort_order: 0,
        protocol: seed.protocol,
        matcher_type: MatcherType::Port,
        matcher_value: seed.listen_port.to_string(),
        port_map_mode: PortMapMode::OneToOne,
        direction: TunnelDirection::Forward,
        hops: Vec::new(),
        targets: vec![TargetDto {
            host: seed.target_host.clone(),
            port: seed.target_port,
            weight: 1,
            dns_policy: None,
            allow_private_lan: target_allow_private(&seed.target_host, ctx),
        }],
        dns_policy: DnsPolicy::PreferV4,
        listen_ip_override: seed.listen_ip_override,
        egress_bind_ip_override: None,
        tcp_idle_timeout_secs: None,
        udp_idle_timeout_secs: None,
        inbound_proxy_protocol: ProxyProtoMode::default(),
        outbound_proxy_protocol: OutboundProxyProto::default(),
        trusted_proxies: Vec::new(),
        guard: GuardDto::default(),
        rate_limit: RateLimitDto::default(),
        cutoff_mode_override: None,
        multiplier_override_bps: None,
        confirm_free_rate: false,
        traffic_limit_bytes: seed.traffic_limit_bytes,
        traffic_reset_cycle: ResetCycle::None,
        traffic_alert_pct: None,
        bandwidth_up_bps: seed.bandwidth_up_bps,
        bandwidth_down_bps: seed.bandwidth_down_bps,
        max_concurrent_conns_override: None,
        max_concurrent_per_ip_override: None,
        expires_at: seed.expires_at,
        listen_port_start: seed.listen_port,
        listen_port_end: seed.listen_port,
    }
}

/// Assemble the outcome, rejecting intra-file duplicates (same
/// `external_ref`, or overlapping listen ip/port/protocol mirroring
/// `services/route/ports.rs` wildcard+proto overlap semantics).
pub(crate) fn finish(
    format: ImportFormat,
    items: Vec<RouteCreateRequest>,
    mut reports: Vec<ImportItemReport>,
    file_warnings: Vec<ImportWarning>,
) -> ImportOutcome {
    let mut kept: Vec<(usize, RouteCreateRequest)> = Vec::new();
    let mut accepted_routes = items.into_iter();
    for report in &mut reports {
        if !report.ok {
            continue;
        }
        let Some(route) = accepted_routes.next() else {
            break;
        };
        if route.targets.iter().any(|t| t.port == 25) {
            let failure =
                ItemFailure::new("invalid_port", "outbound port 25 is blocked", "target_port");
            *report = err_item(report.index, None, Vec::new(), &failure);
            continue;
        }
        // Match the engine's direct UDP plan after source-specific protocol
        // selection. A rejected row must not claim a reference or a port.
        if route.hops.is_empty()
            && matches!(route.protocol, Protocol::Udp | Protocol::TcpUdp)
            && route
                .targets
                .iter()
                .any(|t| t.host.parse::<IpAddr>().is_err())
        {
            let failure = ItemFailure::new(
                "udp_target_requires_ip",
                "direct UDP and TCP+UDP targets require an IPv4 or IPv6 address",
                "target",
            );
            *report = err_item(report.index, None, Vec::new(), &failure);
            continue;
        }
        // Only previously accepted rows can claim an identity. Keep their
        // original source indices even when earlier records were rejected.
        let duplicate = kept.iter().find(|(_, other)| {
            (route.external_ref.is_some() && route.external_ref == other.external_ref)
                || (route.listen_port_start == other.listen_port_start
                    && ip_overlap(
                        effective_ip(route.listen_ip_override.as_deref()),
                        effective_ip(other.listen_ip_override.as_deref()),
                    )
                    && proto_overlap(route.protocol, other.protocol))
        });
        if let Some((index, _)) = duplicate {
            report.ok = false;
            report.error = Some(ApiErrorBody {
                code: ErrorCode::Conflict,
                message: "duplicate import item".into(),
                params: [
                    ("reason_code".into(), "duplicate_item".into()),
                    ("field".into(), "listen".into()),
                    ("conflict_index".into(), index.to_string()),
                ]
                .into(),
                request_id: uuid::Uuid::new_v4().to_string(),
            });
        } else {
            kept.push((report.index, route));
        }
    }
    let accepted = kept.len();
    let total = reports.len();
    ImportOutcome {
        format,
        items: kept.into_iter().map(|(_, route)| route).collect(),
        report: ImportReport {
            format,
            total,
            accepted,
            rejected: total - accepted,
            warnings: file_warnings,
            items: reports,
        },
    }
}

fn effective_ip(listen: Option<&str>) -> &str {
    listen.unwrap_or(WILDCARD_IP)
}
