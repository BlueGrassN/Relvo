//! Offline validation is independent of the live node inventory. It applies
//! both to writes and to persisted data before it can leave the panel.
use std::collections::HashSet;
use std::net::Ipv6Addr;

use relvo_core::dns::valid_target_host;
use uuid::Uuid;

use crate::dto::tunnel_template::TunnelTemplate;
use crate::error::ApiError;
use crate::services::quota::validation;
use crate::services::route::endpoint::{valid_endpoint, valid_hostname};

pub(super) const MAX_PATHS: usize = 100;

pub(super) fn pin(path: &TunnelTemplate) -> Result<Option<Uuid>, ApiError> {
    if path.pin.is_empty() {
        return Ok(None);
    }
    Uuid::try_parse(&path.pin)
        .ok()
        .filter(|id| !id.is_nil() && path.pin.len() == 36)
        .map(Some)
        .ok_or_else(|| validation("pin", "invalid ingress node identifier"))
}

pub(super) fn address(endpoint: &str) -> bool {
    if endpoint.len() > 260 || endpoint.trim() != endpoint || !valid_endpoint(endpoint) {
        return false;
    }
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip.parse::<Ipv6Addr>().is_ok();
    }
    !host.contains(':')
        && valid_target_host(host)
        && valid_hostname(host.strip_suffix('.').unwrap_or(host))
}

pub(super) fn authority<'a>(transport: &str, endpoint: &'a str) -> Option<&'a str> {
    if !matches!(transport, "cdn_wss" | "wss") {
        return address(endpoint).then_some(endpoint);
    }
    let host = endpoint.split('/').next()?;
    if !address(host)
        || endpoint.len() > 512
        || endpoint.contains('|')
        || !endpoint.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let target = relvo_core::TunnelEndpoint {
        scheme: transport.into(),
        endpoint: endpoint.into(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: std::collections::HashMap::new(),
    };
    relvo_core::tunnel_server::validate_builtin_address(&target).ok()?;
    Some(host)
}

fn scheme(name: &str) -> bool {
    name.len() <= 32
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(super) fn check(paths: &[TunnelTemplate]) -> Result<(), ApiError> {
    if paths.len() > MAX_PATHS {
        return Err(validation("paths", "too many tunnel templates"));
    }
    let mut names = HashSet::new();
    for path in paths {
        if path.name.trim() != path.name
            || path.name.is_empty()
            || path.name.encode_utf16().count() > 64
            || path.name.chars().any(char::is_control)
            || !names.insert(path.name.to_lowercase())
        {
            return Err(validation("name", "invalid or duplicate template name"));
        }
        if path.group.is_nil() || !(1..=usize::from(u8::MAX)).contains(&path.legs.len()) {
            return Err(validation("legs", "invalid ingress group or hop count"));
        }
        let mut used = HashSet::new();
        used.extend(pin(path)?);
        for leg in &path.legs {
            if leg.node_id.is_nil()
                || !used.insert(leg.node_id)
                || !scheme(&leg.transport)
                || authority(&leg.transport, &leg.endpoint).is_none()
            {
                return Err(validation("legs", "invalid node, transport or address"));
            }
        }
    }
    Ok(())
}
