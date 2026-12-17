//! Keep the signed target list intact. Only local selector input is encoded
//! here: no rule credential, hint from an extension map or tunnel field is
//! copied to the factory.

use prost::Message;
use relvo_core::TargetEndpoint;
use relvo_core::dns::valid_target_host;
use relvo_core::tcp::{DirectTargets, MAX_DIRECT_TARGETS};
use relvo_proto::v1::{
    DnsPolicy, EgressRulePolicy, MatcherType, Protocol, RuleSpec, TunnelDirection,
};

use super::target_endpoint;

pub(super) fn configure(
    spec: &RuleSpec,
    policy: Option<&EgressRulePolicy>,
    selector: bool,
    options: &mut relvo_core::sockopt::SocketOptions,
) -> Result<(), &'static str> {
    if spec.targets.len() > 1 {
        return admit(spec, policy, selector);
    }
    if spec.hops.is_empty()
        && spec.tunnel_assignment.is_none()
        && let Some(ip) = policy.and_then(|p| p.egress_bind_ip.as_deref())
    {
        options.bind_ip = Some(
            ip.parse::<std::net::IpAddr>()
                .map_err(|_| "invalid direct egress_bind_ip")?
                .to_canonical(),
        );
    }
    Ok(())
}

fn admit(
    spec: &RuleSpec,
    policy: Option<&EgressRulePolicy>,
    enabled: bool,
) -> Result<(), &'static str> {
    if !enabled {
        return Err("multiple targets require an installed direct selector");
    }
    if spec.targets.len() > MAX_DIRECT_TARGETS
        || spec.protocol != i32::from(Protocol::Tcp)
        || spec.matcher_type != i32::from(MatcherType::Port)
        || !spec.match_sni.is_empty()
        || spec.tunnel_direction != i32::from(TunnelDirection::Forward)
        || spec.listen_port_start != spec.listen_port_end
        || !spec.hops.is_empty()
        || spec.tunnel_assignment.is_some()
        || spec
            .pro_extensions
            .contains_key(relvo_proto::SIGNED_GRANT_CAPABILITY)
    {
        return Err("multiple targets require a single direct forward TCP port");
    }
    if let Some(policy) = policy
        && (policy.rule_id != spec.rule_id
            || policy.version != spec.version
            || policy.lifecycle_state != spec.lifecycle_state
            || policy.guard != spec.guard
            || policy.rate_limit != spec.rate_limit
            || policy.outbound_proxy_proto != spec.outbound_proxy_proto
            || policy.egress_bind_ip.is_some())
    {
        return Err("incompatible direct egress policy");
    }
    if let Some(policy) = policy {
        let default = DnsPolicy::try_from(policy.default_dns_policy)
            .map_err(|_| "invalid direct egress DNS policy")?;
        if !matches!(default, DnsPolicy::Unspecified | DnsPolicy::System)
            && spec
                .targets
                .iter()
                .any(|t| t.dns_policy == i32::from(DnsPolicy::Unspecified))
        {
            return Err("explicit DNS policy required for each direct candidate");
        }
    }
    Ok(())
}

pub(super) fn compile(spec: &RuleSpec) -> Result<DirectTargets, String> {
    if spec.targets.iter().any(|t| {
        !valid_target_host(&t.host)
            || t.weight != 1
            || !matches!(u16::try_from(t.port), Ok(p) if p != 0 && p != 25)
    }) {
        return Err("invalid direct target host, weight or port".to_owned());
    }
    let mut input = RuleSpec {
        targets: spec.targets.clone(),
        ..Default::default()
    };
    let block_private = spec.guard.as_ref().is_some_and(|g| g.block_ssrf_private);
    for target in &mut input.targets {
        target.allow_private_lan &= !block_private;
        if target.dns_policy == i32::from(DnsPolicy::Unspecified) {
            target.dns_policy = i32::from(DnsPolicy::System);
        }
    }
    Ok(DirectTargets {
        endpoints: input
            .targets
            .iter()
            .map(target_endpoint)
            .collect::<Result<_, _>>()?,
        selector_input: input.encode_to_vec().into(),
    })
}

/// Decode an in-process selector's immutable factory input. The core checks
/// every returned target against its own independent view before dialing.
pub fn selector_targets(data: &[u8]) -> Result<Vec<TargetEndpoint>, &'static str> {
    let input = RuleSpec::decode(data).map_err(|_| "invalid direct target input")?;
    if !(2..=MAX_DIRECT_TARGETS).contains(&input.targets.len()) {
        return Err("invalid direct target count");
    }
    input
        .targets
        .iter()
        .map(|t| target_endpoint(t).map_err(|_| "invalid direct target"))
        .collect()
}
