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
    fn parse(value: &Value) -> Result<Self, ApiError> {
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
            if !AssignedStreams::known(&listener.scheme)
                || !seen.insert(&listener.scheme)
                || (listener.scheme == "striped_mux" && listener.port == tunnel.port)
            {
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
    serde_json::to_value(Manual::parse(value)?)
        .map_err(|_| ApiError::internal("failed to serialize tunnel endpoint"))
}

/// Resolve either the base listener or one explicitly advertised extension.
pub(crate) fn manual_address(value: &Value, scheme: Option<&str>) -> Option<String> {
    let tunnel = Manual::parse(value).ok()?;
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
