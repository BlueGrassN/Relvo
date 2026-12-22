//! Validate every signed candidate before storing
//! it. The panel never runs a selector or resolves a destination here.

use std::{collections::HashSet, net::IpAddr};

use relvo_core::dns::{
    DnsError, DnsPolicy as WireDnsPolicy, normalize_target_host, valid_target_host,
    validate_candidates,
};

use super::{
    endpoint::ingress_endpoint_of, model::RouteInput, ports::load_existing,
    validate::prepare_with_capabilities, view::input_from_model,
};
use crate::{
    dto::enums::{DnsPolicy, TunnelDirection},
    entity::{node, node_group, route},
    error::{ApiError, ErrorCode},
    services::quota::validation,
};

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

pub(super) fn normalize(input: &mut RouteInput) -> Result<(), ApiError> {
    let mut seen = HashSet::with_capacity(input.targets.len());
    for target in &mut input.targets {
        if target.weight == 0 {
            return Err(validation("targets.weight", "invalid target weight"));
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
pub(crate) async fn check_activation(
    conn: &sea_orm::DatabaseTransaction,
    model: &route::Model,
    capabilities: &super::Capabilities,
) -> Result<(), ApiError> {
    let rule_exhausted = model
        .traffic_limit_bytes
        .is_some_and(|cap| model.traffic_used_bytes >= cap);
    let workspace_error = match crate::services::quota::QuotaService::resolve_policy(
        conn,
        model.workspace_id,
    )
    .await
    {
        Ok(_) => None,
        Err(err) if err.code == ErrorCode::QuotaExceeded => Some(err),
        Err(err) => return Err(err),
    };
    if rule_exhausted || workspace_error.is_some() {
        let continued = match &capabilities.flow {
            Some(flow) => {
                flow.continue_after_quota(
                    conn,
                    model.workspace_id,
                    model.id,
                    workspace_error.is_some(),
                    rule_exhausted,
                )
                .await?
            }
            None => false,
        };
        if !continued {
            return Err(workspace_error.unwrap_or_else(|| {
                ApiError::new(ErrorCode::QuotaExceeded, "route traffic exhausted")
            }));
        }
    }
    let targets = model
        .target_pool_json
        .as_array()
        .ok_or_else(|| validation("targets", "invalid persisted target list"))?;
    let mut input = input_from_model(model)?;
    capabilities.require_available(model, &input)?;
    if input.direction == TunnelDirection::Forward
        && super::ports::check_expansion((input.listen_port_start, input.listen_port_end)).is_ok()
        && targets.len() == 1
        && input.hops.len() <= usize::from(capabilities.streams.path_limit())
        && !super::streams::planned(&input, capabilities.streams)
        && !input
            .hops
            .iter()
            .any(|h| h.selection.is_some() || super::streams::extension(h))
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
    let stored_group = input.shared_egress_group;
    prepare_with_capabilities(conn, &mut input, &existing, Some(model.id), capabilities).await?;
    if stored_group != input.shared_egress_group {
        return Err(validation(
            "hops",
            "egress group changed, save the route before resuming it",
        ));
    }
    Ok(())
}
