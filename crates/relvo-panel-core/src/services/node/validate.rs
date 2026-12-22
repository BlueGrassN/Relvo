//! Address, billing and enum validation for nodes (pure, no DB).
//!
//! Three-address split (#18): `listen_ips` = bind IPs/CIDRs (private
//! allowed); `public_addrs` = public host-route literals (core SSRF
//! gate [`relvo_core::dns::is_ssrf_forbidden_ip`], LAN denied) or
//! syntax-only DDNS hostnames (never resolved); `tunnel_endpoint`
//! may be private (same gate, LAN allowed; metadata/loopback always
//! blocked). Public CIDRs must be host routes. Tunnel addresses are bare hosts.
//! Status: create → `offline`; admin may set `drain`/`offline` only;
//! proto `paused_quota<->FUSED`, reverse lossy (`PENDING`→`offline`).

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::{Value, json};

pub mod billing;
pub mod mapping;
mod tunnel;
pub use billing::{validate_billing_fields, validate_billing_timezone};
pub use tunnel::validate_tunnel_endpoint;
pub(crate) use tunnel::{
    assigned_address, manual_address, public_endpoint, update_endpoint, validate_endpoint_with,
    validate_tunnel_addr, websocket_address,
};

use crate::dto::NodeStatus;
use crate::error::{ApiError, ErrorCode};

pub use mapping::{
    billing_direction_from_str, billing_direction_to_str, group_billing_direction_from_str,
    group_billing_direction_to_str, group_multiplier_mode_from_str, group_multiplier_mode_to_str,
    group_role_from_str, group_role_to_str, origin_from_str, origin_to_str,
    over_limit_action_from_str, over_limit_action_to_str, status_from_str, status_to_str,
};

pub const MAX_NAME_LEN: usize = 128;

pub fn validation_failed(field: &str, message: impl Into<String>) -> ApiError {
    let mut err = ApiError::new(ErrorCode::ValidationFailed, message.into());
    err.params.insert("field".to_string(), field.to_string());
    err
}

fn ssrf_blocked(field: &str, value: &str) -> ApiError {
    let mut err = ApiError::new(
        ErrorCode::SsrfBlocked,
        format!("{field} entry `{value}` is a forbidden address"),
    );
    err.params.insert("field".to_string(), field.to_string());
    err
}

/// Trimmed, non-empty display-name validation shared by nodes/groups.
pub fn validate_name(name: &str, field: &str) -> Result<String, ApiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(validation_failed(
            field,
            format!("{field} must not be empty"),
        ));
    }
    if trimmed.chars().count() > MAX_NAME_LEN {
        return Err(validation_failed(
            field,
            format!("{field} exceeds {MAX_NAME_LEN} characters"),
        ));
    }
    Ok(trimmed.to_string())
}

fn string_array(value: &Value, field: &str) -> Result<Vec<String>, ApiError> {
    let Value::Array(items) = value else {
        return Err(validation_failed(
            field,
            format!("{field} must be an array of strings"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(text) = item else {
            return Err(validation_failed(
                field,
                format!("{field} entries must be strings"),
            ));
        };
        out.push(text.clone());
    }
    Ok(out)
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

/// Validate/normalize a hostname (no resolution): lowercase, one
/// trailing dot stripped, LDH labels, last label not all digits (so
/// malformed IP literals cannot sneak through as names).
pub fn validate_hostname(raw: &str, field: &str) -> Result<String, ApiError> {
    let bad = |message: &str| validation_failed(field, format!("{field}: {message}"));
    let lowered = raw.trim().to_lowercase();
    let host = lowered.strip_suffix('.').unwrap_or(&lowered);
    if host.is_empty() || host.len() > 253 {
        return Err(bad("hostname length invalid"));
    }
    if host.contains("://")
        || host.chars().any(|c| {
            matches!(c, '/' | '?' | '#' | '@' | ':' | '_' | '[' | ']' | '%') || c.is_whitespace()
        })
    {
        return Err(bad("hostname contains forbidden characters"));
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(bad("hostname must not be localhost or a *.localhost name"));
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(bad("hostname label length invalid"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(bad("hostname label must not start or end with '-'"));
        }
        if label.starts_with("0x") {
            return Err(bad("hostname label must not start with '0x'"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(bad("hostname labels must be LDH"));
        }
    }
    let last = labels.last().copied().unwrap_or_default();
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("hostname must not end in an all-numeric label"));
    }
    Ok(host.to_string())
}

/// `ed25519_pubkey` may be empty before enrollment; when present it
/// must be a single whitespace-free token (encoding-agnostic: the
/// panel stores the agent-reported key verbatim until enroll sets it).
pub fn validate_ed25519_pubkey(value: &str) -> Result<String, ApiError> {
    let trimmed = value.trim();
    if trimmed.len() > 1024 {
        return Err(validation_failed(
            "ed25519_pubkey",
            "ed25519_pubkey exceeds 1024 characters",
        ));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(validation_failed(
            "ed25519_pubkey",
            "ed25519_pubkey must not contain whitespace",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_ip_literal(
    text: &str,
    field: &str,
    allow_private_lan: bool,
) -> Result<Option<String>, ApiError> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        if relvo_core::dns::is_ssrf_forbidden_ip(&ip, allow_private_lan) {
            return Err(ssrf_blocked(field, text));
        }
        return Ok(Some(ip.to_canonical().to_string()));
    }
    if let Ok(net) = text.parse::<IpNet>() {
        // Only host routes are addressable endpoints: a network CIDR
        // (e.g. 8.0.0.0/5, 128.0.0.0/1) names a range, not an endpoint,
        // and would sweep in addresses this check never inspected.
        let host_route = match net {
            IpNet::V4(v4) => v4.prefix_len() == 32,
            IpNet::V6(v6) => v6.prefix_len() == 128,
        };
        if !host_route {
            return Err(ssrf_blocked(field, text));
        }
        let network = net.network();
        if relvo_core::dns::is_ssrf_forbidden_ip(&network, allow_private_lan) {
            return Err(ssrf_blocked(field, text));
        }
        return Ok(Some(net.to_string()));
    }
    Ok(None)
}

/// `listen_ips`: array of IP literals / CIDRs; private allowed.
pub fn validate_listen_ips(value: &Value) -> Result<Value, ApiError> {
    let field = "listen_ips";
    let entries = string_array(value, field)?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in &entries {
        let trimmed = entry.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            out.push(ip.to_canonical().to_string());
        } else if let Ok(net) = trimmed.parse::<IpNet>() {
            out.push(net.to_string());
        } else {
            return Err(validation_failed(
                field,
                format!("listen_ips entry `{entry}` is not an IP address or CIDR"),
            ));
        }
    }
    Ok(json!(dedup_preserve_order(out)))
}

/// Node/group `public_addrs`: array of public IP/CIDR literals or
/// DDNS hostnames. IP literals must pass the core SSRF gate with
/// private LAN denied; hostnames are syntax-only.
pub fn validate_public_addrs(value: &Value, field: &str) -> Result<Value, ApiError> {
    let entries = string_array(value, field)?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in &entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err(validation_failed(
                field,
                format!("{field} entry must not be empty"),
            ));
        }
        if let Some(normalized) = validate_ip_literal(trimmed, field, false)? {
            out.push(normalized);
        } else {
            out.push(validate_hostname(trimmed, field)?);
        }
    }
    Ok(json!(dedup_preserve_order(out)))
}

/// `nat_port_map`: optional passthrough shapes (object or array).
/// Deep NAT semantics are owned by the route/port-map layer; here we
/// only pin the container shape so scalars cannot be stored.
pub fn validate_nat_port_map(value: &Value) -> Result<Value, ApiError> {
    match value {
        Value::Object(_) | Value::Array(_) | Value::Null => Ok(value.clone()),
        _ => Err(validation_failed(
            "nat_port_map",
            "nat_port_map must be an object, array, or null",
        )),
    }
}

/// Admin status-transition gate (see module docs).
pub fn validate_status_transition(current: NodeStatus, target: NodeStatus) -> Result<(), ApiError> {
    if current == target {
        return Ok(());
    }
    match target {
        NodeStatus::Drain | NodeStatus::Offline => Ok(()),
        NodeStatus::Online | NodeStatus::PausedQuota => Err(validation_failed(
            "status",
            format!(
                "status {target:?} cannot be set by admin updates; \
                 online is hub-observed and paused_quota is billing-owned"
            ),
        )),
    }
}

/// ER status -> proto wire status (hub boundary).
#[must_use]
pub fn to_proto_status(status: NodeStatus) -> relvo_proto::v1::NodeStatus {
    use relvo_proto::v1::NodeStatus as Proto;
    match status {
        NodeStatus::Online => Proto::Online,
        NodeStatus::Offline => Proto::Offline,
        NodeStatus::Drain => Proto::Draining,
        NodeStatus::PausedQuota => Proto::Fused,
    }
}

/// Proto wire status -> ER status (lossy reverse; see module docs).
pub fn from_proto_status(status: relvo_proto::v1::NodeStatus) -> Result<NodeStatus, ApiError> {
    use relvo_proto::v1::NodeStatus as Proto;
    match status {
        Proto::Online => Ok(NodeStatus::Online),
        Proto::Offline | Proto::Pending | Proto::Revoked => Ok(NodeStatus::Offline),
        Proto::Draining => Ok(NodeStatus::Drain),
        Proto::Fused => Ok(NodeStatus::PausedQuota),
        Proto::Unspecified => Err(validation_failed("status", "unspecified proto node status")),
    }
}
