//! Pure scalar/target/hop-shape validation for route save.

use std::net::IpAddr;
use std::str::FromStr;

use super::endpoint::{normalize_cidrs, valid_endpoint};
use super::model::RouteInput;
use crate::dto::enums::{CutoffMode, MatcherType, Protocol, TunnelDirection};
use crate::error::{ApiError, ErrorCode};
use crate::services::quota::{validation, with_params};

pub(super) fn validate_scalars(input: &mut RouteInput) -> Result<(), ApiError> {
    if let Some(bps) = input.multiplier_override_bps {
        if bps < 0 {
            return Err(validation("multiplier_override_bps", "must be >= 0"));
        }
        if bps == 0 {
            // No confirm field exists in the frozen DTO: reject 0x
            // overrides rather than silently granting free traffic.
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
    normalize_cidrs(&mut input.trusted_proxies, "trusted_proxies")?;
    normalize_cidrs(&mut input.guard.src_allow_cidrs, "guard.src_allow_cidrs")?;
    normalize_cidrs(&mut input.guard.src_deny_cidrs, "guard.src_deny_cidrs")?;
    validate_proxy(input)?;
    validate_mode(input)
}

fn validate_proxy(input: &RouteInput) -> Result<(), ApiError> {
    use crate::dto::enums::{OutboundProxyProto, ProxyProtoMode};
    // UDP tunnel options are checked together by udp_mux_eligible.
    if !input.hops.is_empty() && input.protocol != Protocol::Tcp {
        return Ok(());
    }
    if input.inbound_proxy_protocol != ProxyProtoMode::Off && input.trusted_proxies.is_empty() {
        return Err(validation(
            "trusted_proxies",
            "inbound PROXY protocol requires a trusted source",
        ));
    }
    if matches!(input.protocol, Protocol::Udp | Protocol::TcpUdp)
        && input.inbound_proxy_protocol == ProxyProtoMode::V1Only
    {
        return Err(validation(
            "inbound_proxy_protocol",
            "UDP requires PROXY protocol v2",
        ));
    }
    if matches!(
        (input.protocol, input.outbound_proxy_protocol),
        (Protocol::Udp, OutboundProxyProto::TcpStream)
            | (
                Protocol::Tcp | Protocol::TcpUdp,
                OutboundProxyProto::UdpDgram
            )
    ) {
        return Err(validation(
            "outbound_proxy_protocol",
            "outbound PROXY protocol is incompatible with the route protocol",
        ));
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
    // Keep the dedicated signed UDP error for tunnels in streams::udp_mux_eligible.
    if !input.hops.is_empty() || input.protocol == Protocol::Tcp {
        return Ok(());
    }
    if input.cutoff_mode_override == Some(CutoffMode::HardCut) {
        return Err(validation(
            "cutoff_mode_override",
            "hard_cut requires TCP only, use graceful_drain for UDP or TCP+UDP",
        ));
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
fn valid_grant_proof(proof: &str) -> bool {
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
                // The panel uses list order, while the agent sorts on hop_index.
                if position != 0 || hop.hop_index != 0 {
                    return Err(validation(
                        "hops.grant_id",
                        "grant is only allowed on the first hop (hop_index 0)",
                    ));
                }
                if !valid_grant_proof(proof.expose()) {
                    return Err(validation(
                        "hops.proof",
                        "proof must encode 1..=256 bytes as hex",
                    ));
                }
            }
        }
        if !hop.endpoint.trim().is_empty() && !valid_endpoint(&hop.endpoint) {
            return Err(validation("hops.endpoint", "endpoint must be host:port"));
        }
    }
    Ok(())
}
