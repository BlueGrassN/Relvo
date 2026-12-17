//! Stored route model -> input/response views.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use super::hops::hops_from_value;
use super::model::{RouteInput, route_ports};
use crate::dto::enums::RouteLifecycleState;
use crate::dto::route::RouteResponse;
use crate::entity::route;
use crate::error::ApiError;
use crate::services::quota::model::parse_enum;

pub(crate) fn input_from_model(model: &route::Model) -> Result<RouteInput, ApiError> {
    let guard = model.guard_policy_json.clone();
    let (listen_port_start, listen_port_end) = route_ports(model);

    Ok(RouteInput {
        workspace_id: model.workspace_id,
        ingress_group_id: Some(model.ingress_group_id),
        pinned_ingress_node_id: model.pinned_ingress_node_id,
        external_ref: model.external_ref.clone(),
        metadata: model.metadata.clone(),
        remark: model.remark.clone(),
        tags: serde_json::from_value(model.tags.clone()).map_err(|_| {
            ApiError::internal(format!("invalid stored tags for route {}", model.id))
        })?,
        sort_order: model.sort_order,
        protocol: parse_enum(&model.protocol, "protocol", model.id)?,
        matcher_type: parse_enum(&model.matcher_type, "matcher_type", model.id)?,
        matcher_value: model.matcher_value.clone(),
        port_map_mode: parse_enum(&model.port_map_mode, "port_map_mode", model.id)?,
        direction: parse_enum(&model.direction, "direction", model.id)?,
        hops: hops_from_value(&model.hops_json)?,
        targets: super::model::stored_targets(model.target_pool_json.clone(), model.id)?,
        dns_policy: parse_enum(&model.dns_policy, "dns_policy", model.id)?,
        listen_ip_override: model.listen_ip_override.clone(),
        egress_bind_ip_override: model.egress_bind_ip_override.clone(),
        tcp_idle_timeout_secs: model
            .tcp_idle_timeout_secs
            .map(u32::try_from)
            .transpose()
            .map_err(|_| {
                ApiError::internal(format!(
                    "invalid stored tcp_idle_timeout_secs for route {}",
                    model.id
                ))
            })?,
        udp_idle_timeout_secs: model
            .udp_idle_timeout_secs
            .map(u32::try_from)
            .transpose()
            .map_err(|_| {
                ApiError::internal(format!(
                    "invalid stored udp_idle_timeout_secs for route {}",
                    model.id
                ))
            })?,
        inbound_proxy_protocol: parse_enum(
            &model.inbound_proxy_protocol,
            "inbound_proxy_protocol",
            model.id,
        )?,
        outbound_proxy_protocol: parse_enum(
            &model.outbound_proxy_protocol,
            "outbound_proxy_protocol",
            model.id,
        )?,
        trusted_proxies: guard.trusted_proxies,
        guard: guard.guard,
        rate_limit: guard.rate_limit,
        cutoff_mode_override: model.cutoff_mode_override,
        multiplier_override_bps: model.multiplier_override_bps,
        traffic_limit_bytes: model.traffic_limit_bytes,
        traffic_reset_cycle: parse_enum(
            &model.traffic_reset_cycle,
            "traffic_reset_cycle",
            model.id,
        )?,
        traffic_alert_pct: model.traffic_alert_pct,
        bandwidth_up_bps: model.bandwidth_up_bps,
        bandwidth_down_bps: model.bandwidth_down_bps,
        max_concurrent_conns_override: model
            .max_concurrent_conns_override
            .map(u32::try_from)
            .transpose()
            .map_err(|_| {
                ApiError::internal(format!(
                    "invalid stored max_concurrent_conns_override for route {}",
                    model.id
                ))
            })?,
        max_concurrent_per_ip_override: model
            .max_concurrent_per_ip_override
            .map(u32::try_from)
            .transpose()
            .map_err(|_| {
                ApiError::internal(format!(
                    "invalid stored max_concurrent_per_ip_override for route {}",
                    model.id
                ))
            })?,
        expires_at: model.expires_at,
        listen_port_start,
        listen_port_end,
        expiry_explicit: false,
    })
}

pub(crate) fn to_response(model: &route::Model) -> Result<RouteResponse, ApiError> {
    let input = input_from_model(model)?;
    // Hash only the public configuration. Accounting and lifecycle changes
    // must not invalidate an edit or expose write-only hop material.
    let mut response = RouteResponse {
        config_revision: String::new(),
        id: model.id,
        workspace_id: model.workspace_id,
        ingress_group_id: Some(model.ingress_group_id),
        pinned_ingress_node_id: model.pinned_ingress_node_id,
        external_ref: model.external_ref.clone(),
        metadata: model.metadata.clone(),
        remark: model.remark.clone(),
        tags: input.tags,
        sort_order: model.sort_order,
        lifecycle_state: RouteLifecycleState::Active,
        protocol: input.protocol,
        matcher_type: input.matcher_type,
        matcher_value: model.matcher_value.clone(),
        port_map_mode: input.port_map_mode,
        direction: input.direction,
        hops: input.hops,
        targets: input.targets,
        dns_policy: input.dns_policy,
        listen_ip_override: model.listen_ip_override.clone(),
        egress_bind_ip_override: model.egress_bind_ip_override.clone(),
        tcp_idle_timeout_secs: input.tcp_idle_timeout_secs,
        udp_idle_timeout_secs: input.udp_idle_timeout_secs,
        inbound_proxy_protocol: input.inbound_proxy_protocol,
        outbound_proxy_protocol: input.outbound_proxy_protocol,
        trusted_proxies: input.trusted_proxies,
        guard: input.guard,
        rate_limit: input.rate_limit,
        cutoff_mode_override: input.cutoff_mode_override,
        multiplier_override_bps: model.multiplier_override_bps,
        traffic_limit_bytes: model.traffic_limit_bytes,
        traffic_used_bytes: 0,
        traffic_reset_cycle: input.traffic_reset_cycle,
        traffic_reset_at: None,
        traffic_alert_pct: model.traffic_alert_pct,
        bandwidth_up_bps: model.bandwidth_up_bps,
        bandwidth_down_bps: model.bandwidth_down_bps,
        max_concurrent_conns_override: input.max_concurrent_conns_override,
        max_concurrent_per_ip_override: input.max_concurrent_per_ip_override,
        expires_at: model.expires_at,
        listen_port_start: input.listen_port_start,
        listen_port_end: input.listen_port_end,
    };
    response.config_revision = serde_json::to_vec(&response)
        .map(|bytes| URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)))
        .map_err(|_| {
            ApiError::internal(format!("cannot encode revision for route {}", model.id))
        })?;
    response.lifecycle_state = model.lifecycle_state;
    response.traffic_used_bytes = model.traffic_used_bytes;
    response.traffic_reset_at = model.traffic_reset_at;
    Ok(response)
}
