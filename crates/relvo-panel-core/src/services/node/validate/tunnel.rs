//! The same endpoint format is used by node edits, route placement, path
//! templates, batch operations and the signed stream projection.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{validate_hostname, validate_ip_literal, validation_failed};
use crate::{error::ApiError, services::node::managed, state::AssignedStreams};

const FIELD: &str = "tunnel_endpoint";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manual {
    addr: String,
    port: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tunnel_listens: Vec<Listener>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    scheme: String,
    addr: String,
    port: u16,
}

pub(crate) fn validate_tunnel_addr(text: &str) -> Result<String, ApiError> {
    let host = match validate_ip_literal(text.trim(), FIELD, true)? {
        Some(ip) => ip,
        None => validate_hostname(text, FIELD)?,
    };
    if !relvo_core::dns::valid_target_host(&host) {
        return Err(validation_failed(
            FIELD,
            "expected a bare host or IP address",
        ));
    }
    Ok(host)
}

fn validate_listener(addr: &str, port: u16) -> Result<String, ApiError> {
    if port == 0 || port == 25 {
        return Err(validation_failed(FIELD, "invalid tunnel listener port"));
    }
    validate_tunnel_addr(addr)
}

impl Manual {
    fn parse(value: &Value, streams: Option<AssignedStreams>) -> Result<Self, ApiError> {
        // Serde also accepts positional sequences for derived structs.
        // Only named objects are part of the node format.
        if !value.is_object()
            || value
                .get("tunnel_listens")
                .and_then(Value::as_array)
                .is_some_and(|entries| entries.len() > 16 || entries.iter().any(|e| !e.is_object()))
        {
            return Err(validation_failed(FIELD, "expected named listener objects"));
        }
        let mut tunnel = Self::deserialize(value).map_err(|_| {
            validation_failed(
                FIELD,
                "expected addr and integer port with optional tunnel_listens",
            )
        })?;
        tunnel.addr = validate_listener(&tunnel.addr, tunnel.port)?;
        let mut seen = std::collections::HashSet::new();
        for listener in &mut tunnel.tunnel_listens {
            let valid = if listener.scheme == "wss" {
                listener.port != tunnel.port || listener.addr != tunnel.addr
            } else {
                AssignedStreams::valid_name(&listener.scheme)
                    && streams.is_none_or(|s| {
                        s.supports_port(&listener.scheme, listener.port == tunnel.port)
                    })
            };
            if !valid || !seen.insert(&listener.scheme) {
                return Err(validation_failed(
                    FIELD,
                    "invalid or duplicate stream listener",
                ));
            }
            listener.addr = validate_listener(&listener.addr, listener.port)?;
        }
        Ok(tunnel)
    }
}

/// Direct nodes use null. The panel allocates the port for `auto_tls`.
pub fn validate_tunnel_endpoint(value: &Value) -> Result<Value, ApiError> {
    validate_endpoint_with(value, AssignedStreams::default())
}

/// Return the listeners this panel can administer. The primary endpoint
/// and the built-in WebSocket listener remain available independently.
pub(crate) fn public_endpoint(value: &Value, streams: AssignedStreams) -> Value {
    let mut result = value.clone();
    if let Some(fields) = result.as_object_mut()
        && let Some(Value::Array(listeners)) = fields.get_mut("tunnel_listens")
        && !listeners.is_empty()
    {
        listeners.retain(|entry| {
            entry["scheme"]
                .as_str()
                .is_some_and(|scheme| scheme == "wss" || streams.supports(scheme))
        });
        if listeners.is_empty() {
            fields.remove("tunnel_listens");
        }
    }
    result
}

pub(crate) fn update_endpoint(
    stored: &Value,
    requested: &Value,
    streams: AssignedStreams,
) -> Result<Value, ApiError> {
    let normalized = validate_endpoint_with(requested, streams)?;
    let visible = public_endpoint(stored, streams);
    if &visible != stored {
        // Saving an otherwise unmodified form cannot erase hidden listeners.
        if normalized == visible {
            return Ok(stored.clone());
        }
        return Err(crate::services::quota::conflict(
            "required listener extensions are unavailable",
        ));
    }
    Ok(normalized)
}

pub(crate) fn validate_endpoint_with(
    value: &Value,
    streams: AssignedStreams,
) -> Result<Value, ApiError> {
    if value.is_null() {
        return Ok(Value::Null);
    }
    if managed::requested(value) {
        let addr = value
            .get("addr")
            .and_then(Value::as_str)
            .filter(|_| value.as_object().is_some_and(|o| o.len() == 2))
            .ok_or_else(|| validation_failed(FIELD, "auto_tls requires exactly mode and addr"))?;
        return Ok(json!({"mode":"auto_tls", "addr":validate_tunnel_addr(addr)?}));
    }
    serde_json::to_value(Manual::parse(value, Some(streams))?)
        .map_err(|_| ApiError::internal("failed to serialize tunnel endpoint"))
}

pub(crate) fn manual_address(value: &Value) -> Option<String> {
    address(&Manual::parse(value, None).ok()?, None)
}

pub(crate) fn websocket_address(value: &Value) -> Option<String> {
    address(&Manual::parse(value, None).ok()?, Some("wss"))
}

pub(crate) fn assigned_address(
    value: &Value,
    scheme: &str,
    streams: AssignedStreams,
) -> Option<String> {
    address(&Manual::parse(value, Some(streams)).ok()?, Some(scheme))
}

fn address(tunnel: &Manual, scheme: Option<&str>) -> Option<String> {
    let (addr, port) = if let Some(scheme) = scheme {
        let entry = tunnel.tunnel_listens.iter().find(|e| e.scheme == scheme)?;
        (&entry.addr, entry.port)
    } else {
        (&tunnel.addr, tunnel.port)
    };
    Some(addr.parse::<IpAddr>().map_or_else(
        |_| format!("{addr}:{port}"),
        |ip| SocketAddr::new(ip, port).to_string(),
    ))
}
