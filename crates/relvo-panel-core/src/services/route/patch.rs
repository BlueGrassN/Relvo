//! `RouteUpdateRequest` patch application over a stored input.
//! Omitted fields stay unchanged. Explicit null clears nullable fields.

use super::model::RouteInput;
use crate::dto::enums::MatcherType;
use crate::dto::route::RouteUpdateRequest;
fn apply_patch_a(input: &mut RouteInput, req: &RouteUpdateRequest) {
    if let Some(v) = req.ingress_group_id {
        input.ingress_group_id = Some(v);
    }
    if let Some(v) = req.pinned_ingress_node_id {
        input.pinned_ingress_node_id = v;
    }
    if let Some(v) = &req.external_ref {
        input.external_ref.clone_from(v);
    }
    if let Some(v) = &req.metadata {
        input.metadata.clone_from(v);
    }
    if let Some(v) = &req.remark {
        input.remark.clone_from(v);
    }
    if let Some(v) = &req.tags {
        input.tags.clone_from(v);
    }
    if let Some(v) = req.sort_order {
        input.sort_order = v;
    }
    if let Some(v) = req.protocol {
        input.protocol = v;
    }
    if let Some(v) = req.matcher_type {
        input.matcher_type = v;
    }
    if let Some(v) = &req.matcher_value {
        input.matcher_value.clone_from(v);
    }
    if let Some(v) = req.port_map_mode {
        input.port_map_mode = v;
    }
    if let Some(v) = req.direction {
        input.direction = v;
    }
    if let Some(v) = &req.hops {
        input.hops.clone_from(v);
    }
    if let Some(v) = &req.targets {
        input.targets.clone_from(v);
    }
    if let Some(v) = req.dns_policy {
        input.dns_policy = v;
    }
    if let Some(v) = &req.listen_ip_override {
        input.listen_ip_override.clone_from(v);
    }
    if let Some(v) = &req.egress_bind_ip_override {
        input.egress_bind_ip_override.clone_from(v);
    }
    if let Some(v) = req.tcp_idle_timeout_secs {
        input.tcp_idle_timeout_secs = v;
    }
    if let Some(v) = req.udp_idle_timeout_secs {
        input.udp_idle_timeout_secs = v;
    }
}

pub(crate) fn apply_patch(input: &mut RouteInput, req: &RouteUpdateRequest) {
    apply_patch_a(input, req);
    apply_patch_b(input, req);
}

fn apply_patch_b(input: &mut RouteInput, req: &RouteUpdateRequest) {
    if let Some(v) = req.inbound_proxy_protocol {
        input.inbound_proxy_protocol = v;
    }
    if let Some(v) = req.outbound_proxy_protocol {
        input.outbound_proxy_protocol = v;
    }
    if let Some(v) = &req.trusted_proxies {
        input.trusted_proxies.clone_from(v);
    }
    if let Some(v) = &req.guard {
        input.guard = v.clone();
    }
    if let Some(v) = &req.rate_limit {
        input.rate_limit = v.clone();
    }
    if let Some(v) = req.cutoff_mode_override {
        input.cutoff_mode_override = v;
    }
    if let Some(v) = req.multiplier_override_bps {
        input.multiplier_override_bps = v;
        input.confirm_free_rate = req.confirm_free_rate;
    }
    if let Some(v) = req.traffic_limit_bytes {
        input.traffic_limit_bytes = v;
    }
    if let Some(v) = req.traffic_reset_cycle {
        input.traffic_reset_cycle = v;
    }
    if let Some(v) = req.traffic_alert_pct {
        input.traffic_alert_pct = v;
    }
    if let Some(v) = req.bandwidth_up_bps {
        input.bandwidth_up_bps = v;
    }
    if let Some(v) = req.bandwidth_down_bps {
        input.bandwidth_down_bps = v;
    }
    if let Some(v) = req.max_concurrent_conns_override {
        input.max_concurrent_conns_override = v;
    }
    if let Some(v) = req.max_concurrent_per_ip_override {
        input.max_concurrent_per_ip_override = v;
    }
    if let Some(v) = req.expires_at {
        input.expires_at = v;
        input.expiry_explicit = true;
    }
    if let Some(v) = req.listen_port_start {
        input.listen_port_start = v;
    }
    if let Some(v) = req.listen_port_end {
        input.listen_port_end = v;
    }
    // Single-field port updates (port matcher only): supplying only
    // listen ports clears the stored matcher_value, supplying only
    // matcher_value clears the stored listen pair; the agreement
    // check in resolve_ports then applies only when both were
    // explicitly supplied. For tls_sni routes both fields are
    // independent (matcher_value is the SNI, ports are the listen
    // pair) and neither normalization branch may fire.
    if input.matcher_type == MatcherType::Port {
        let ports_explicit = req.listen_port_start.is_some() || req.listen_port_end.is_some();
        if ports_explicit && req.matcher_value.is_none() {
            input.matcher_value = String::new();
        }
        if req.matcher_value.is_some() && !ports_explicit {
            input.listen_port_start = 0;
            input.listen_port_end = 0;
        }
    }
}
