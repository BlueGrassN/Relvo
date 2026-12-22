//! Stored route model -> input/response views.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use super::hops::hops_from_value;
use super::model::{RouteInput, route_ports};
use crate::dto::enums::RouteLifecycleState;
use crate::dto::route::{RouteManagement, RouteResponse};
use crate::entity::route;
use crate::error::ApiError;
use crate::services::quota::model::parse_enum;

impl super::Capabilities {
    /// Check the stored plan, not a proposed replacement. A client must not
    /// turn an unavailable assignment into a direct route by dropping fields.
    fn can_present(&self, model: &route::Model, input: &RouteInput, managed: bool) -> bool {
        if (model.lifecycle_state == RouteLifecycleState::SuspendedExtension || managed)
            && !self
                .activation_gate
                .as_ref()
                .is_some_and(|gate| gate.allows_extension_resume())
        {
            return false;
        }
        if input.targets.len() > 1 && (self.selector.is_none() || self.streams.targets.is_none()) {
            return false;
        }
        if self.streams.path_limit.is_none()
            && input.hops.len() > usize::from(self.streams.path_limit())
        {
            return false;
        }
        if self.streams.policy_for(input).is_some() && self.selector.is_some() {
            return true;
        }
        input.shared_egress_group.is_none()
            && input.hops.iter().all(|hop| {
                hop.selection.is_none()
                    && (super::streams::native_scheme(hop) || self.streams.supports(&hop.scheme))
            })
    }

    pub(super) fn require_available(
        &self,
        model: &route::Model,
        input: &RouteInput,
    ) -> Result<(), ApiError> {
        if !self.can_present(model, input, super::peer::managed(model)) {
            return Err(crate::services::quota::conflict(
                "required route extensions are unavailable",
            ));
        }
        Ok(())
    }
}

impl super::RouteService {
    pub(super) fn display(&self, model: &route::Model) -> Result<RouteResponse, ApiError> {
        project(model, Some(&self.capabilities))
    }
}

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
        shared_egress_group: guard.shared_egress_group,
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
        confirm_free_rate: model.multiplier_override_bps == Some(0),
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
    project(model, None)
}

fn project(
    model: &route::Model,
    capabilities: Option<&super::Capabilities>,
) -> Result<RouteResponse, ApiError> {
    let input = input_from_model(model)?;
    let managed = super::peer::managed(model);
    let hidden = capabilities.is_some_and(|c| !c.can_present(model, &input, managed));
    // Hash only the public configuration. Accounting and lifecycle changes
    // must not invalidate an edit or expose write-only hop material.
    let mut response = RouteResponse {
        management: None,
        ingress_public_addrs: Vec::new(),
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
    response.management = if super::peer::withdrawn(model) {
        Some(RouteManagement::Released)
    } else if managed {
        Some(RouteManagement::Managed)
    } else {
        hidden.then_some(RouteManagement::Unavailable)
    };
    if hidden {
        // Keep the same revision for status joins and optimistic concurrency.
        // Hide the entire plan: an empty hop list with a target means direct.
        response.hops.clear();
        response.targets.clear();
        if managed {
            // The owner may have stored remote identities and agreement
            // references here even after it released the local listener.
            response.metadata = None;
            response.external_ref = None;
            response.remark.clear();
            response.tags.clear();
            response.listen_ip_override = None;
            response.egress_bind_ip_override = None;
        }
    }
    Ok(response)
}
