//! Pure scalar/target/hop-shape validation for route save.

use std::net::IpAddr;
use std::str::FromStr;

use super::endpoint::{normalize_cidrs, valid_endpoint};
use super::model::RouteInput;
use crate::dto::enums::{
    MatcherType, OutboundProxyProto, Protocol, ProxyProtoMode, TunnelDirection,
};
use crate::error::{ApiError, ErrorCode};
use crate::services::quota::{validation, with_params};

pub(super) fn validate_scalars(input: &mut RouteInput) -> Result<(), ApiError> {
    if let Some(bps) = input.multiplier_override_bps {
        if bps < 0 {
            return Err(validation("multiplier_override_bps", "must be >= 0"));
        }
        if bps == 0 && !input.confirm_free_rate {
            return Err(validation(
                "multiplier_override_bps",
                "0x multiplier override requires confirmation",
            ));
        }
    }
    for (field, value) in [
        ("traffic_limit_bytes", input.traffic_limit_bytes),
        ("bandwidth_up_bps", input.bandwidth_up_bps),
        ("bandwidth_down_bps", input.bandwidth_down_bps),
    ] {
        if value.is_some_and(|v| v < 0) {
            return Err(validation(field, "must be >= 0"));
        }
    }
    if input
        .traffic_alert_pct
        .is_some_and(|v| !(1..=100).contains(&v))
    {
        return Err(validation("traffic_alert_pct", "must be 1..=100"));
    }
    if input.expiry_explicit
        && let Some(exp) = input.expires_at
        && exp <= chrono::Utc::now()
    {
        return Err(validation("expires_at", "must be in the future"));
    }
    for (field, value) in [
        ("tcp_idle_timeout_secs", input.tcp_idle_timeout_secs),
        ("udp_idle_timeout_secs", input.udp_idle_timeout_secs),
        (
            "max_concurrent_conns_override",
            input.max_concurrent_conns_override,
        ),
        (
            "max_concurrent_per_ip_override",
            input.max_concurrent_per_ip_override,
        ),
    ] {
        if value.is_some_and(|v| i32::try_from(v).is_err()) {
            return Err(validation(field, "value out of range"));
        }
    }
    for (field, value) in [
        ("listen_ip_override", &mut input.listen_ip_override),
        (
            "egress_bind_ip_override",
            &mut input.egress_bind_ip_override,
        ),
    ] {
        if let Some(raw) = value {
            *raw = IpAddr::from_str(raw.trim())
                .map_err(|_| validation(field, "invalid IP address"))?
                .to_canonical()
                .to_string();
        }
    }
    validate_proxy_modes(
        input.protocol,
        input.inbound_proxy_protocol,
        input.outbound_proxy_protocol,
        &mut input.trusted_proxies,
    )?;
    normalize_cidrs(&mut input.guard.src_allow_cidrs, "guard.src_allow_cidrs")?;
    normalize_cidrs(&mut input.guard.src_deny_cidrs, "guard.src_deny_cidrs")?;
    validate_mode(input)
}

/// Validate a route's PROXY protocol versions and normalize its trust list.
pub fn validate_proxy_modes(
    protocol: Protocol,
    inbound: ProxyProtoMode,
    outbound: OutboundProxyProto,
    trusted_proxies: &mut [String],
) -> Result<(), ApiError> {
    normalize_cidrs(trusted_proxies, "trusted_proxies")?;
    if inbound != ProxyProtoMode::Off && trusted_proxies.is_empty() {
        return Err(validation(
            "trusted_proxies",
            "inbound PROXY protocol requires a trusted source",
        ));
    }
    if protocol != Protocol::Tcp {
        for (field, v1) in [
            ("inbound_proxy_protocol", inbound == ProxyProtoMode::V1),
            (
                "outbound_proxy_protocol",
                outbound == OutboundProxyProto::V1,
            ),
        ] {
            if v1 {
                return Err(validation(field, "PROXY protocol v1 requires TCP"));
            }
        }
    }
    Ok(())
}

fn validate_mode(input: &RouteInput) -> Result<(), ApiError> {
    if input.direction == TunnelDirection::Reverse {
        super::reverse::shape(input)?;
    }
    let matcher = (input.matcher_type == MatcherType::TlsSni).then(|| input.matcher_value.trim());
    if matcher.is_some() && !input.hops.is_empty() {
        return Err(validation(
            "matcher_type",
            "TLS-SNI matching requires direct TCP",
        ));
    }
    let field = if matcher.is_some() {
        "matcher_value"
    } else {
        "guard"
    };
    let policy = relvo_core::peek::SniPolicy::compile(
        matcher,
        &input.guard.sni_whitelist,
        &input.guard.sni_blacklist,
    )
    .map_err(|error| validation(field, error))?;
    if policy.is_some() && (input.protocol != Protocol::Tcp || input.targets.len() != 1) {
        return Err(validation(field, "SNI requires one TCP target"));
    }
    Ok(())
}

/// The direct UDP plan pins a literal socket address. Keep tunnel names
/// unresolved for the final egress, and allow per-connection TCP DNS.
pub(super) fn validate_direct_udp(input: &RouteInput) -> Result<(), ApiError> {
    // Keep the dedicated signed UDP error for tunnels in streams::udp_eligible.
    if !input.hops.is_empty() || input.protocol == Protocol::Tcp {
        return Ok(());
    }
    if !matches!(input.targets.as_slice(), [target] if target.host.parse::<IpAddr>().is_ok()) {
        return Err(validation(
            "targets.host",
            "direct UDP requires an IP literal",
        ));
    }
    Ok(())
}

pub(super) fn validate_targets(input: &RouteInput) -> Result<(), ApiError> {
    if input.targets.len() != 1 {
        return Err(validation(
            "targets",
            "community routes require exactly one target",
        ));
    }
    validate_direct_udp(input)?;
    let target = &input.targets[0];
    if !relvo_core::dns::valid_target_host(&target.host) {
        return Err(validation("targets.host", "invalid target host"));
    }
    if !(1..=65_535).contains(&target.port) {
        return Err(validation("targets.port", "port out of range"));
    }
    if target.weight == 0 {
        return Err(validation("targets.weight", "must be >= 1"));
    }
    if input.guard.block_port_25 && target.port == 25 {
        return Err(validation(
            "targets.port",
            "port 25 blocked by guard policy",
        ));
    }
    let policy = target.dns_policy.unwrap_or(input.dns_policy);
    let literal = target
        .host
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical());
    let required_v4 = match policy {
        crate::dto::enums::DnsPolicy::V4Only => Some(true),
        crate::dto::enums::DnsPolicy::V6Only => Some(false),
        _ => None,
    };
    if let Some(ip) = literal
        && required_v4.is_some_and(|v4| v4 != ip.is_ipv4())
    {
        return Err(validation(
            "targets.dns_policy",
            "target address conflicts with DNS family",
        ));
    }
    if let Some(bind) = &input.egress_bind_ip_override {
        let source = bind
            .parse::<IpAddr>()
            .map_err(|_| validation("egress_bind_ip_override", "invalid IP address"))?;
        if required_v4
            .or_else(|| literal.map(|ip| ip.is_ipv4()))
            .is_some_and(|v4| v4 != source.is_ipv4())
        {
            return Err(validation(
                "egress_bind_ip_override",
                "source and target address families must match",
            ));
        }
    }
    if let Some(ip) = literal
        && relvo_core::dns::is_ssrf_forbidden_ip(
            &ip,
            target.allow_private_lan && !input.guard.block_ssrf_private,
        )
    {
        return Err(with_params(
            ErrorCode::SsrfBlocked,
            "target IP is forbidden",
            [("host".into(), target.host.clone())],
        ));
    }
    Ok(())
}

// Count hex pairs as snapshot_db::hex_bytes decodes them, without making
// another copy of the proof. The RV frame accepts 1..=256 decoded bytes.
pub(super) fn valid_grant_proof(proof: &str) -> bool {
    let mut digits = 0_usize;
    for byte in proof.bytes().filter(|b| !b.is_ascii_whitespace()) {
        if !byte.is_ascii_hexdigit() || digits == 2 * 256 {
            return false;
        }
        digits += 1;
    }
    digits > 0 && digits.is_multiple_of(2)
}

pub(super) fn validate_hops_shape(input: &RouteInput) -> Result<(), ApiError> {
    for (position, hop) in input.hops.iter().enumerate() {
        match (hop.grant_id, &hop.proof) {
            (None, None) => {}
            (None, Some(_)) => return Err(validation("hops.grant_id", "proof requires grant_id")),
            (Some(_), None) => return Err(validation("hops.proof", "grant_id requires proof")),
            (Some(_), Some(proof)) => {
                // A grant authorizes one receiver and cannot cover a relay chain.
                if input.hops.len() != 1 || position != 0 || hop.hop_index != 0 {
                    return Err(validation(
                        "hops.grant_id",
                        "grant requires a single hop (hop_index 0)",
                    ));
                }
                if !valid_grant_proof(proof.expose()) {
                    return Err(validation(
                        "hops.proof",
                        "proof must encode 1..=256 bytes as hex",
                    ));
                }
                return Err(validation(
                    "hops.grant_id",
                    "grants require a separate binding",
                ));
            }
        }
        if explicit_websocket(hop) {
            if input.direction != crate::dto::enums::TunnelDirection::Forward {
                return Err(validation(
                    "hops.endpoint",
                    "WebSocket paths require forward tunnels",
                ));
            }
            validate_websocket(hop)?;
        } else if !hop.endpoint.trim().is_empty() && !valid_endpoint(&hop.endpoint) {
            return Err(validation("hops.endpoint", "endpoint must be host:port"));
        }
    }
    Ok(())
}

pub(super) fn explicit_websocket(hop: &crate::dto::HopDto) -> bool {
    hop.scheme == "cdn_wss" || (hop.scheme == "wss" && hop.endpoint.contains('/'))
}

pub(super) fn validate_websocket(hop: &crate::dto::HopDto) -> Result<(), ApiError> {
    use crate::dto::enums::NodeOrigin;
    let endpoint = relvo_core::TunnelEndpoint {
        scheme: hop.scheme.clone(),
        endpoint: hop.endpoint.clone(),
        via_endpoint: (!hop.via_endpoint.is_empty()).then(|| hop.via_endpoint.clone()),
        server_name: (!hop.server_name.is_empty()).then(|| hop.server_name.clone()),
        pinned_spki_sha256: (!hop.pinned_spki_sha256.is_empty())
            .then(|| hop.pinned_spki_sha256.clone()),
        auth_credential: None,
        pro_extensions: std::collections::HashMap::new(),
    };
    if hop.origin != NodeOrigin::Local
        || hop.grant_id.is_some()
        || hop.proof.is_some()
        || hop.tunnel_credential.is_some()
        || hop.endpoint.len() > 512
        || hop.endpoint.contains('|')
        || !hop.endpoint.bytes().all(|b| b.is_ascii_graphic())
        || !hop.endpoint.split('/').next().is_some_and(valid_endpoint)
        || relvo_core::tunnel_server::validate_builtin_address(&endpoint).is_err()
        || hop
            .pinned_spki_sha256
            .bytes()
            .any(|b| b.is_ascii_uppercase())
    {
        return Err(validation(
            "hops.endpoint",
            "invalid local WebSocket endpoint or identity",
        ));
    }
    Ok(())
}
