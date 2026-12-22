//! Authenticate the signed outgoing edge before constructing its dialer.
use super::{Arc, RuleSpec, RuntimeConfig, TunnelDirection, TunnelRole, tunnel_endpoint_of};
use crate::runtime::route::build_route_decision;
use relvo_core::ResolvedHop;

pub(super) fn check_signed_hops(
    config: &RuntimeConfig,
    role: TunnelRole,
    spec: &RuleSpec,
    hops: &[ResolvedHop],
) -> Result<Option<Arc<dyn relvo_core::TargetSelector>>, &'static str> {
    let mut selector = None;
    for (index, hop) in hops.iter().enumerate() {
        for key in hop
            .pro_extensions
            .keys()
            .filter(|k| relvo_proto::stage::is_policy(k))
        {
            if !config.known_extensions.contains(key)
                || !spec
                    .pro_extensions
                    .contains_key(relvo_proto::stage::CAPABILITY)
                || !matches!(
                    (role, index),
                    (TunnelRole::Ingress, 0) | (TunnelRole::Relay, 1)
                )
                || index + 1 != hops.len()
                || selector.is_some()
            {
                return Err("unsupported stage selection");
            }
            let factory = config
                .selector_factory
                .as_ref()
                .ok_or("missing stage selector")?;
            let decision = build_route_decision(spec).map_err(|_| "invalid stage route")?;
            let installed = factory(&decision);
            installed.validate_selection(config.node_id, spec)?;
            selector = Some(installed);
        }
    }
    if let Some(key) = hops
        .iter()
        .flat_map(|h| h.pro_extensions.keys())
        .chain(spec.pro_extensions.keys())
        .find(|key| relvo_proto::is_ingress_policy(key))
    {
        if !matches!(role, TunnelRole::Ingress | TunnelRole::Egress)
            || hops.len() != 1
            || !config.known_extensions.contains(key)
        {
            return Err("invalid signed selection policy");
        }
        let factory = config
            .selector_factory
            .as_ref()
            .ok_or("missing selection policy handler")?;
        let decision = build_route_decision(spec).map_err(|_| "invalid selection decision")?;
        factory(&decision).validate_selection(config.node_id, spec)?;
    }
    // The separately signed grant never substitutes for hop authentication.
    for hop in hops {
        if hop.tunnel_credential.is_some() {
            return Err("signed tunnels require certificate-only authentication");
        }
        if hop.scheme == "cdn_wss" {
            if !config.enrolled_cdn || !relvo_proto::requires_route_stage(spec) {
                return Err("CDN requires an enrolled transport and local plan");
            }
            relvo_transport::registry::validate_builtin_address(&tunnel_endpoint_of(hop))
                .map_err(|_| "invalid CDN address")?;
        } else if !matches!(hop.scheme.as_str(), "tls" | "wss") {
            if !config.assigned_streams.contains(&hop.scheme)
                || (spec.protocol == i32::from(relvo_proto::v1::Protocol::Udp)
                    && !config.assigned_udp.contains(&hop.scheme))
            {
                return Err("unsupported private tunnel transport");
            }
            if spec.tunnel_direction == i32::from(TunnelDirection::Reverse) {
                // register_return binds the address and server name to
                // the signed ingress. The hop itself names the exit.
                continue;
            }
            relvo_transport::registry::validate_assigned_address(
                &tunnel_endpoint_of(hop),
                hop.node_id,
            )
            .map_err(|_| "invalid assigned tunnel endpoint or server name")?;
        }
    }
    Ok(selector)
}
