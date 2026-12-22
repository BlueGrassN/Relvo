//! Merged-state validation for node updates: the full post-update
//! row is validated before `crud::update_node` writes anything, so a
//! rejected update bumps no version.

use chrono::Utc;
use serde_json::Value;

use super::crud::canonical_pool_spec;
use super::validate::{
    billing_direction_from_str, billing_direction_to_str, over_limit_action_from_str,
    over_limit_action_to_str, status_from_str, status_to_str, update_endpoint,
    validate_billing_fields, validate_ed25519_pubkey, validate_listen_ips, validate_name,
    validate_nat_port_map, validate_public_addrs, validate_status_transition,
};
use crate::entity::node;
use crate::error::ApiError;
pub(super) struct MergedNodeUpdate {
    pub(super) name: String,
    pub(super) status: String,
    pub(super) port_pool_spec: String,
    pub(super) reserved_ports: String,
    pub(super) nat_port_map: Option<Value>,
    pub(super) listen_ips: Value,
    pub(super) public_addrs: Value,
    pub(super) tunnel_endpoint: Value,
    pub(super) ed25519_pubkey: String,
    pub(super) monthly_traffic_limit_bytes: Option<i64>,
    pub(super) billing_reset_day: i32,
    pub(super) billing_timezone: String,
    pub(super) node_billing_direction: String,
    pub(super) over_limit_action: String,
    pub(super) provider: Option<String>,
    pub(super) expires_at: Option<chrono::DateTime<Utc>>,
    pub(super) max_offline_secs: Option<i32>,
}

pub(super) fn validate_node_update(
    current: &node::Model,
    req: &crate::dto::NodeUpdateRequest,
    streams: crate::state::AssignedStreams,
) -> Result<MergedNodeUpdate, ApiError> {
    let name = match &req.name {
        Some(value) => validate_name(value, "name")?,
        None => current.name.clone(),
    };
    let current_status = status_from_str(&current.status)?;
    let new_status = match req.status {
        Some(target) => {
            validate_status_transition(current_status, target)?;
            target
        }
        None => current_status,
    };
    let merged_pool = req
        .port_pool_spec
        .as_deref()
        .unwrap_or(&current.port_pool_spec);
    let merged_reserved = req
        .reserved_ports
        .as_deref()
        .unwrap_or(&current.reserved_ports);
    let (port_pool_spec, reserved_ports) = canonical_pool_spec(merged_pool, merged_reserved)?;
    let nat_port_map = match &req.nat_port_map {
        Some(value) => value.as_ref().map(validate_nat_port_map).transpose()?,
        None => current.nat_port_map.clone(),
    };
    let listen_ips = match &req.listen_ips {
        Some(value) => validate_listen_ips(value)?,
        None => current.listen_ips.clone(),
    };
    let public_addrs = match &req.public_addrs {
        Some(value) => validate_public_addrs(value, "public_addrs")?,
        None => current.public_addrs.clone(),
    };
    let tunnel_endpoint = match &req.tunnel_endpoint {
        Some(value) => update_endpoint(&current.tunnel_endpoint, value, streams)?,
        None => current.tunnel_endpoint.clone(),
    };
    let ed25519_pubkey = match &req.ed25519_pubkey {
        Some(value) => validate_ed25519_pubkey(value)?,
        None => current.ed25519_pubkey.clone(),
    };
    let billing_reset_day = req.billing_reset_day.unwrap_or(current.billing_reset_day);
    let merged_timezone = req
        .billing_timezone
        .as_deref()
        .unwrap_or(&current.billing_timezone);
    let monthly = req
        .monthly_traffic_limit_bytes
        .unwrap_or(current.monthly_traffic_limit_bytes);
    let max_offline = req.max_offline_secs.unwrap_or(current.max_offline_secs);
    let timezone =
        validate_billing_fields(billing_reset_day, merged_timezone, monthly, max_offline)?;
    let direction = match req.node_billing_direction {
        Some(direction) => direction,
        None => billing_direction_from_str(&current.node_billing_direction)?,
    };
    let action = match req.over_limit_action {
        Some(action) => action,
        None => over_limit_action_from_str(&current.over_limit_action)?,
    };
    let provider = req.provider.as_ref().unwrap_or(&current.provider).clone();
    Ok(MergedNodeUpdate {
        name,
        status: status_to_str(new_status).to_string(),
        port_pool_spec,
        reserved_ports,
        nat_port_map,
        listen_ips,
        public_addrs,
        tunnel_endpoint,
        ed25519_pubkey,
        monthly_traffic_limit_bytes: monthly,
        billing_reset_day,
        billing_timezone: timezone,
        node_billing_direction: billing_direction_to_str(direction).to_string(),
        over_limit_action: over_limit_action_to_str(action).to_string(),
        provider: provider.filter(|p| !p.trim().is_empty()),
        expires_at: req.expires_at.unwrap_or(current.expires_at),
        max_offline_secs: max_offline,
    })
}
