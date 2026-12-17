//! Map eligible route rows to a rule and its optional receiving policy.
//! This pair stays together until all required grant material is authorized.
use crate::{entity::workspace_member, error::ApiError, services::quota::map_db};
use relvo_proto::v1::{
    EgressRulePolicy, GuardPolicy, HopSpec, RateLimitSpec, RuleSpec, TargetSpec, TunnelAssignment,
};
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter};
use std::collections::BTreeMap;
use uuid::Uuid;

use super::super::snapshot_map::{
    cutoff, direction, inbound_proxy, lifecycle_for_node, matcher, origin, outbound_proxy,
    port_map, protocol,
};
use crate::dto::route_parts::{GuardDto, HopDto};
use crate::entity::route;
use crate::services::quota::cutoff as quota;
use crate::services::route::direct::{MAX_TARGETS, wire_dns_policy};
use crate::services::route::model::RouteInput;
use crate::services::route::model::route_ports;

/// Hex (already validated at route save time where applicable);
/// undecodable secrets degrade to empty rather than failing the
/// whole snapshot — credential bytes are never logged.
fn hex_bytes(text: &str) -> Vec<u8> {
    let normalized: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (pairs, remainder) = normalized.as_chunks::<2>();
    if !remainder.is_empty() || !normalized.iter().all(u8::is_ascii_hexdigit) {
        return Vec::new();
    }
    pairs
        .iter()
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Convert the effective bit rate once for the byte token bucket. A
/// positive limit must never round to the unlimited sentinel.
fn byte_rate(bits_per_sec: Option<i64>, default: u64) -> u64 {
    match bits_per_sec
        .and_then(|bits| u64::try_from(bits).ok())
        .unwrap_or(default)
    {
        0 => 0,
        bits => (bits / 8).max(1),
    }
}

fn guard_proto(guard: GuardDto, max_connections: Option<u32>, per_ip: Option<u32>) -> GuardPolicy {
    GuardPolicy {
        block_port_25: guard.block_port_25,
        block_ssrf_private: guard.block_ssrf_private,
        src_allow_cidrs: guard.src_allow_cidrs,
        src_deny_cidrs: guard.src_deny_cidrs,
        require_tls: guard.require_tls,
        block_plain_http: guard.block_plain_http,
        peek_timeout_ms: guard.peek_timeout_ms,
        max_concurrent_conns: max_connections.unwrap_or(guard.max_concurrent_conns),
        max_concurrent_per_ip: per_ip.unwrap_or(guard.max_concurrent_per_ip),
        sni_whitelist: guard.sni_whitelist,
        sni_blacklist: guard.sni_blacklist,
        block_http_bittorrent: guard.block_http_bittorrent,
        ..Default::default()
    }
}

fn rate_proto(input: &RouteInput) -> RateLimitSpec {
    let mut rate = RateLimitSpec {
        burst_bytes: input.rate_limit.burst_bytes,
        max_conns: input.rate_limit.max_conns,
        ..Default::default()
    };
    let base = input.rate_limit.default_rate_bps;
    rate.set_byte_rates(
        byte_rate(input.bandwidth_up_bps, base),
        byte_rate(input.bandwidth_down_bps, base),
    );
    rate
}

fn hop_proto(hop: &HopDto) -> HopSpec {
    HopSpec {
        hop_index: hop.hop_index,
        node_id: hop.node_id.to_string(),
        scheme: hop.scheme.clone(),
        endpoint: hop.endpoint.clone(),
        via_endpoint: hop.via_endpoint.clone(),
        server_name: hop.server_name.clone(),
        pinned_spki_sha256: hop.pinned_spki_sha256.clone(),
        tunnel_credential: hop
            .tunnel_credential
            .as_ref()
            .map_or_else(Vec::new, |s| hex_bytes(s.expose())),
        origin: origin(hop.origin),
        grant_id: hop.grant_id.map(|id| id.to_string()),
        proof: hop.proof.as_ref().map(|s| hex_bytes(s.expose())),
        pro_extensions: if crate::services::route::streams::extension(hop) {
            [(hop.scheme.clone(), b"1".to_vec())].into()
        } else {
            std::collections::HashMap::new()
        },
    }
}

pub(super) type ProjectedRule = (RuleSpec, Option<EgressRulePolicy>);

/// A deletion would inherit the old rule's cutoff. Send the decision in
/// a signed inactive rule, carrying no targets, tunnel secrets or authority.
/// Another route can spend the final grant before this route reports usage.
pub(super) fn quota_suspension(
    model: &route::Model,
    transport: crate::dto::enums::Protocol,
    workspace: Option<&quota::Workspace>,
) -> Option<RuleSpec> {
    let exceeded = model.lifecycle_state == crate::dto::enums::RouteLifecycleState::QuotaExceeded
        || (model.lifecycle_state == crate::dto::enums::RouteLifecycleState::Active
            && (workspace.is_some_and(|ws| !ws.has_capacity)
                || model
                    .traffic_limit_bytes
                    .is_some_and(|limit| model.traffic_used_bytes >= limit)));
    if !exceeded {
        return None;
    }
    // An exhausted workspace withdraws every listener before its next report.
    // UDP and mixed rules drain existing sessions and cannot take a hard cut.
    let mode = (transport == crate::dto::enums::Protocol::Tcp)
        .then(|| quota::mode(model.cutoff_mode_override, workspace));
    Some(RuleSpec {
        rule_id: model.id.to_string(),
        protocol: protocol(transport),
        lifecycle_state: relvo_proto::v1::RouteLifecycleState::SuspendedQuota.into(),
        cutoff_mode: cutoff(mode),
        ..Default::default()
    })
}

pub(super) fn authorized_pool(
    rule: &RuleSpec,
    topology: &super::Topology,
    group: Uuid,
    node: Uuid,
) -> bool {
    let private = rule.targets.iter().any(|t| t.allow_private_lan);
    (2..=MAX_TARGETS).contains(&rule.targets.len())
        && rule.hops.is_empty()
        && rule.tunnel_assignment.is_none()
        && (!private
            || rule
                .guard
                .as_ref()
                .is_some_and(|guard| !guard.block_ssrf_private))
        && topology.allows_direct_pool(group, node, private)
}

pub(super) fn project(
    model: &route::Model,
    input: RouteInput,
    assignment: Option<TunnelAssignment>,
    user_id: String,
    node_status: &str,
    node_id: Uuid,
) -> ProjectedRule {
    let rate = rate_proto(&input);
    let guard = guard_proto(
        input.guard,
        input.max_concurrent_conns_override,
        input.max_concurrent_per_ip_override,
    );
    let trusted_proxies = input.trusted_proxies;
    let (port_start, port_end) = route_ports(model);
    let lifecycle_state = lifecycle_for_node(model.lifecycle_state, node_status);
    let hops = input.hops;
    let targets: Vec<TargetSpec> = input
        .targets
        .into_iter()
        .map(|t| TargetSpec {
            host: t.host,
            port: t.port,
            weight: t.weight,
            dns_policy: i32::from(wire_dns_policy(t.dns_policy.unwrap_or(input.dns_policy))),
            allow_private_lan: t.allow_private_lan,
        })
        .collect();
    let rule = RuleSpec {
        pro_extensions: if hops
            .first()
            .is_some_and(|h| h.origin == crate::dto::enums::NodeOrigin::Peer)
        {
            let digest = model
                .metadata
                .as_ref()
                .and_then(|m| m["commitment"].as_str())
                .map(hex_bytes)
                .unwrap_or_default();
            [(relvo_proto::SIGNED_PEER_CAPABILITY.to_owned(), digest)].into()
        } else if assignment.is_some() && model.protocol == "udp" {
            [(
                relvo_proto::SIGNED_UDP_MUX_CAPABILITY.to_owned(),
                b"1".to_vec(),
            )]
            .into()
        } else {
            std::collections::HashMap::new()
        },
        tunnel_assignment: assignment,
        rule_id: model.id.to_string(),
        user_id,
        version: 0,
        lifecycle_state,
        protocol: protocol(input.protocol),
        listen_addr: input
            .listen_ip_override
            .unwrap_or_else(|| "0.0.0.0".to_owned()),
        listen_port_start: port_start,
        listen_port_end: port_end,
        port_map_mode: port_map(input.port_map_mode),
        matcher_type: matcher(input.matcher_type),
        match_sni: if model.matcher_type == "tls_sni" {
            model.matcher_value.clone()
        } else {
            String::new()
        },
        inbound_proxy_proto: inbound_proxy(input.inbound_proxy_protocol),
        outbound_proxy_proto: outbound_proxy(input.outbound_proxy_protocol),
        trusted_proxies,
        tunnel_direction: direction(input.direction),
        hops: hops.iter().map(hop_proto).collect(),
        targets,
        guard: Some(guard.clone()),
        rate_limit: Some(rate.clone()),
        cutoff_mode: cutoff(model.cutoff_mode_override),
        udp_idle_timeout_secs: input.udp_idle_timeout_secs.unwrap_or(0),
        tcp_idle_timeout_secs: input.tcp_idle_timeout_secs.unwrap_or(0),
    };
    let is_last_hop = hops.last().is_some_and(|h| h.node_id == node_id);
    let direct_ingress = hops.is_empty();
    let egress = (is_last_hop || direct_ingress).then(|| EgressRulePolicy {
        rule_id: model.id.to_string(),
        version: 0,
        lifecycle_state,
        guard: Some(guard),
        rate_limit: Some(rate),
        default_dns_policy: i32::from(wire_dns_policy(input.dns_policy)),
        outbound_proxy_proto: outbound_proxy(input.outbound_proxy_protocol),
        egress_bind_ip: input.egress_bind_ip_override,
        ..Default::default()
    });
    (rule, egress)
}

pub(super) async fn workspace_user(
    db: &DatabaseTransaction,
    cache: &mut BTreeMap<Uuid, String>,
    workspace_id: Uuid,
) -> Result<String, ApiError> {
    if let Some(user) = cache.get(&workspace_id) {
        return Ok(user.clone());
    }
    let members = workspace_member::Entity::find()
        .filter(workspace_member::Column::WorkspaceId.eq(workspace_id))
        .all(db)
        .await
        .map_err(map_db)?;
    let user = members
        .into_iter()
        .map(|m| m.user_id.to_string())
        .min()
        .unwrap_or_default();
    cache.insert(workspace_id, user.clone());
    Ok(user)
}
