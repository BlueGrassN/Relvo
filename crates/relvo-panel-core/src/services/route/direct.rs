//! Ordered TCP failover. Validate every signed candidate before storing
//! it. The panel never runs a selector or resolves a destination here.

use std::{collections::HashSet, net::IpAddr};

use relvo_core::{
    TargetSelector,
    dns::{
        DnsError, DnsPolicy as WireDnsPolicy, normalize_target_host, valid_target_host,
        validate_candidates,
    },
};
use sea_orm::ConnectionTrait;

use super::{
    endpoint::ingress_endpoint_of, model::RouteInput, ports::load_existing,
    validate::prepare_with_capabilities, view::input_from_model,
};
use crate::{
    dto::enums::{DnsPolicy, MatcherType, Protocol, TunnelDirection},
    entity::{node, node_group, route},
    error::{ApiError, ErrorCode},
    services::quota::validation,
};

pub(crate) const MAX_TARGETS: usize = 8;

pub(crate) fn wire_dns_policy(policy: DnsPolicy) -> WireDnsPolicy {
    match policy {
        DnsPolicy::PreferV4 => WireDnsPolicy::AutoIpv4First,
        DnsPolicy::PreferV6 => WireDnsPolicy::AutoIpv6First,
        DnsPolicy::V4Only => WireDnsPolicy::Ipv4Only,
        DnsPolicy::V6Only => WireDnsPolicy::Ipv6Only,
    }
}

fn canonical_host(host: &str) -> String {
    host.parse::<IpAddr>().map_or_else(
        |_| normalize_target_host(host),
        |ip| ip.to_canonical().to_string(),
    )
}

pub(super) fn normalize(
    input: &mut RouteInput,
    selector: Option<&dyn TargetSelector>,
) -> Result<(), ApiError> {
    if selector.is_none() {
        return Err(validation(
            "targets",
            "multiple targets require an installed selector",
        ));
    }
    if !(2..=MAX_TARGETS).contains(&input.targets.len()) {
        return Err(validation(
            "targets",
            "expected two to eight direct targets",
        ));
    }
    if input.protocol != Protocol::Tcp
        || input.matcher_type != MatcherType::Port
        || input.direction != TunnelDirection::Forward
        || !input.hops.is_empty()
        || input.egress_bind_ip_override.is_some()
    {
        return Err(validation(
            "targets",
            "multiple targets require direct forward TCP without egress binding",
        ));
    }
    let mut seen = HashSet::with_capacity(input.targets.len());
    for target in &mut input.targets {
        if target.weight != 1 {
            return Err(validation(
                "targets.weight",
                "ordered direct targets require weight 1",
            ));
        }
        let port = u16::try_from(target.port)
            .ok()
            .filter(|port| !matches!(port, 0 | 25))
            .ok_or_else(|| validation("targets.port", "invalid direct target port"))?;
        if !valid_target_host(&target.host) {
            return Err(validation("targets.host", "invalid direct target host"));
        }
        target.host = canonical_host(&target.host);
        if !seen.insert((target.host.clone(), port)) {
            return Err(validation("targets", "duplicate direct target"));
        }
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            let allow_lan = target.allow_private_lan && !input.guard.block_ssrf_private;
            validate_candidates(
                &[ip],
                port,
                wire_dns_policy(target.dns_policy.unwrap_or(input.dns_policy)),
                allow_lan,
                true,
            )
            .map_err(|error| match error {
                DnsError::AllAddressesBlockedBySsrf => {
                    ApiError::new(ErrorCode::SsrfBlocked, "direct target IP is forbidden")
                }
                _ => validation("targets.dns_policy", "invalid direct address or DNS family"),
            })?;
        }
    }
    Ok(())
}

/// Run after explicit/automatic port resolution and group or node selection.
pub(super) fn check_listener(
    input: &RouteInput,
    group: &node_group::Model,
    nodes: &[node::Model],
) -> Result<(), ApiError> {
    if input.targets.len() <= 1 {
        return Ok(());
    }
    if input.listen_port_start != input.listen_port_end {
        return Err(validation(
            "listen_port_start",
            "multiple targets require one listening port",
        ));
    }
    let same_port: HashSet<_> = input
        .targets
        .iter()
        .filter(|target| target.port == input.listen_port_start)
        .map(|target| target.host.as_str())
        .collect();
    if same_port.is_empty() {
        return Ok(());
    }
    let is_local = |host: &str| {
        // Saved public addresses and listen IPs may use host-route CIDRs.
        let host = host.trim().trim_matches(['[', ']']);
        let host = host.parse::<ipnet::IpNet>().map_or_else(
            |_| canonical_host(host),
            |net| net.addr().to_canonical().to_string(),
        );
        same_port.contains(host.as_str())
    };
    let includes_listener = |value: &serde_json::Value| {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .any(is_local)
    };
    let local = input.listen_ip_override.as_deref().is_some_and(is_local)
        || group.public_addrs.as_ref().is_some_and(includes_listener)
        || nodes.iter().any(|node| {
            includes_listener(&node.listen_ips)
                || includes_listener(&node.public_addrs)
                || ingress_endpoint_of(node)
                    .and_then(|endpoint| endpoint.rsplit_once(':').map(|(host, _)| is_local(host)))
                    .unwrap_or(false)
        });
    if local {
        return Err(ApiError::new(
            ErrorCode::LoopDetected,
            "direct target points to its listener",
        ));
    }
    Ok(())
}

/// Resume and expiry extension must recheck placement-dependent rules.
pub(crate) async fn check_activation<C: ConnectionTrait>(
    conn: &C,
    model: &route::Model,
    capabilities: &super::Capabilities,
) -> Result<(), ApiError> {
    if model
        .traffic_limit_bytes
        .is_some_and(|cap| model.traffic_used_bytes >= cap)
    {
        return Err(ApiError::new(
            ErrorCode::QuotaExceeded,
            "route traffic exhausted",
        ));
    }
    crate::services::quota::QuotaService::resolve_policy(conn, model.workspace_id).await?;
    let targets = model
        .target_pool_json
        .as_array()
        .ok_or_else(|| validation("targets", "invalid persisted target list"))?;
    let mut input = input_from_model(model)?;
    if input.direction == TunnelDirection::Forward
        && targets.len() == 1
        && !input.hops.iter().any(super::streams::extension)
        && !super::weighted::requested(&input)
    {
        // Apply the same admission checks on resume and expiry extension.
        super::scalars::validate_scalars(&mut input)?;
        super::scalars::validate_targets(&input)?;
        return super::validate::check_runtime_shape(&input);
    }
    // Activation only writes lifecycle fields. A missing binding filled in
    // by prepare would never reach the stored route used by the snapshot.
    if input.direction == TunnelDirection::Reverse
        && input
            .hops
            .iter()
            .any(|hop| hop.endpoint.is_empty() || hop.server_name.is_empty())
    {
        return Err(validation(
            "hops.endpoint",
            "missing reverse ingress binding",
        ));
    }
    let existing = load_existing(conn).await?;
    prepare_with_capabilities(conn, &mut input, &existing, Some(model.id), capabilities).await?;
    Ok(())
}
