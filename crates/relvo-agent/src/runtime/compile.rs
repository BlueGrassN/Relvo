//! `RuleSpec` → engine `Rule` compilation with fail-closed per-rule
//! errors (one bad rule never poisons the batch: it is reported
//! `Failed` and omitted, the rest still reconcile).
//!
//! Documented limitations surfaced here (never silently dropped):
//! - hop grant/proof is forwarded on `ResolvedHop` (validated
//!   `1..=256` B, paired `grant_id`+`proof`); the receiving tunnel node
//!   rejects it unless a verifier approves it;
//! - multiple targets require an installed selector.
//!   Outbound Proxy Protocol
//!   on tunnel rules compiles: the egress node applies it from its
//!   local egress policy with per-connection metadata;
//! - `peek_timeout_ms` is plumbed into `TcpConfig`'s late-peek
//!   deadline (`0` = core default 3s; the pre-dial TLS peek remains
//!   capped at 3s by the peek module). Direct outbound Proxy
//!   Protocol is plumbed (`TcpConfig` for TCP, `UdpProxyConfig`
//!   `send_v2` for UDP), and per-rule `udp_idle_timeout_secs` into
//!   `Rule::udp_idle_override`;
//! - TLS-SNI matches one direct TCP listener before any upstream dial;
//! - Signed rates apply independently in each direction.
//!   `max_conns` fills the guard cap when the guard leaves it unset.

use std::collections::{HashMap, HashSet};
mod cache;
mod direct;
pub use direct::selector_targets;
mod fingerprint;
mod proxy;
pub use cache::RuleCache;
pub(super) use cache::copy_revision;
pub use fingerprint::routes_fingerprint;
pub use proxy::ProxyModes;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use relvo_core::ResolvedHop;
use relvo_core::dns::valid_target_host;
use relvo_core::engine::Rule;
use relvo_core::guard::{GuardConfig, GuardModule, GuardOccupancy, SourceIpPolicy};
use relvo_core::metrics::RuleMetrics;
use relvo_core::peek::PeekPolicy;
use relvo_core::port_range::expand_rule_ports;
use relvo_core::sockopt::SocketOptions;
use relvo_core::tcp::TcpConfig;
use relvo_core::udp::UdpProxyConfig;
use relvo_proto::v1::{CutoffMode, Protocol, RouteLifecycleState, RuleSpec, TunnelDirection};
use uuid::Uuid;

use super::route::{build_hops, target_endpoint};
use crate::snapshot::Snapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileStatus {
    Applied,
    Failed(String),
    SkippedInactive,
}

#[derive(Debug, Clone)]
pub struct RuleCompileOutcome {
    pub rule_id: Uuid,
    pub version: u64,
    pub status: CompileStatus,
    pub actual_listen_port: u32,
}

pub struct CompiledSnapshot {
    pub rules: Vec<Arc<Rule>>,
    pub routes: HashMap<Uuid, Vec<ResolvedHop>>,
    pub outcomes: Vec<RuleCompileOutcome>,
}

pub struct CompileParams<'a> {
    pub metrics_for: &'a (dyn Fn(Uuid) -> Arc<RuleMetrics> + Send + Sync),
    pub direct_options: SocketOptions,
}

#[allow(
    clippy::too_many_lines,
    reason = "single-pass validation pipeline; guard/tcp split into helper"
)]
fn compile_rule(
    spec: &RuleSpec,
    engine_revision: u64,
    params: &CompileParams<'_>,
    occupancy: Arc<GuardOccupancy>,
    cache: &mut RuleCache,
) -> Result<(Arc<Rule>, Vec<ResolvedHop>, u32), String> {
    let rule_id = Uuid::parse_str(&spec.rule_id).map_err(|_| "invalid rule_id".to_owned())?;
    let protocol = Protocol::try_from(spec.protocol).map_err(|_| "unknown protocol".to_owned())?;
    if protocol == Protocol::Unspecified {
        return Err("protocol unspecified".to_owned());
    }
    let reverse = spec.tunnel_direction == i32::from(TunnelDirection::Reverse);
    if reverse
        && !spec.tunnel_assignment.as_ref().is_some_and(|a| {
            a.role == i32::from(relvo_proto::v1::TunnelRole::Ingress)
                && relvo_proto::validate_tunnel_assignment(spec, &a.recipient_node_id).is_ok()
        })
    {
        return Err("reverse connection requires a signed ingress assignment".to_owned());
    }
    let listen_ip: IpAddr = spec
        .listen_addr
        .trim()
        .parse()
        .map_err(|_| "invalid listen_addr".to_owned())?;
    if let SocketAddr::V6(v6) = SocketAddr::new(listen_ip, 0)
        && v6.scope_id() != 0
    {
        return Err("scoped IPv6 listeners are unsupported".to_owned());
    }
    let first = spec
        .targets
        .first()
        .ok_or_else(|| "rule has no targets".to_owned())?;
    if !valid_target_host(&first.host) {
        return Err("invalid target host".to_owned());
    }
    let target_port =
        u16::try_from(first.port).map_err(|_| "target port out of range".to_owned())?;
    if target_port == 0 {
        return Err("target port 0 is invalid".to_owned());
    }
    let guard = spec.guard.as_ref();
    let block_ssrf = guard.is_some_and(|g| g.block_ssrf_private);
    let allow_lan = first.allow_private_lan && !block_ssrf;
    let adapter = if spec.listen_port_end.saturating_sub(spec.listen_port_start) >= 256 {
        let provider = cache
            .flow
            .as_ref()
            .filter(|provider| {
                guard.is_some_and(|g| g.pro_extensions.contains_key(provider.capability()))
            })
            .ok_or("unsupported listener range")?;
        if !spec.hops.is_empty() || spec.targets.len() != 1 {
            return Err("listener adapter needs a single direct target".into());
        }
        Some(provider.listener(spec)?)
    } else {
        let expanded = expand_rule_ports(spec, first.port, 256)
            .map_err(|error| format!("invalid listen/target ports: {error}"))?;
        if guard.is_some_and(|g| g.block_port_25) && expanded.iter().any(|(_, t)| *t == 25) {
            return Err("outbound port 25 is blocked by guard policy".to_owned());
        }
        None
    };
    let Ok(
        mapping @ (relvo_proto::v1::PortMapMode::PortToPort
        | relvo_proto::v1::PortMapMode::Range1To1),
    ) = relvo_proto::v1::PortMapMode::try_from(spec.port_map_mode)
    else {
        return Err("unknown port_map_mode".to_owned());
    };
    let mut hops = build_hops(spec)?;
    if reverse {
        let [hop] = hops.as_mut_slice() else {
            return Err("one return hop required".to_owned());
        };
        if (hop.scheme != "tls" && !relvo_proto::is_extension_scheme(&hop.scheme))
            || hop.grant.is_some()
            || hop.tunnel_credential.is_some()
        {
            return Err("return hop must use local certificate TLS".to_owned());
        }
        hop.scheme = relvo_core::tunnel_server::return_scheme(&hop.scheme);
    }
    let cutoff = match CutoffMode::try_from(spec.cutoff_mode) {
        Ok(CutoffMode::Unspecified) => CutoffMode::KeepExisting,
        Ok(mode) => mode,
        Err(_) => return Err("unknown cutoff_mode".to_owned()),
    };
    let (mut guard_module, tcp, udp_proxy) =
        build_guard_tcp_udp(spec, rule_id, protocol, params, occupancy, cache)?;
    let end = if let Some(adapter) = adapter {
        Arc::get_mut(&mut guard_module)
            .ok_or("shared guard during compilation")?
            .set_listener(adapter);
        spec.listen_port_start
    } else {
        spec.listen_port_end
    };
    let rule = Rule {
        version: engine_revision,
        listen_ip,
        ports: u16::try_from(spec.listen_port_start)
            .map_err(|_| "listen port start out of range".to_owned())?
            ..=u16::try_from(end).map_err(|_| "listen port end out of range".to_owned())?,
        mapping,
        protocol,
        cutoff,
        hops: hops.iter().map(|h| h.node_id).collect(),
        target: {
            let mut target_ep = target_endpoint(first)?;
            if target_ep.dns_policy == relvo_proto::v1::DnsPolicy::Unspecified {
                // Direct-engine default only; egress preserves
                // Unspecified for the core default-policy fallback.
                target_ep.dns_policy = relvo_proto::v1::DnsPolicy::System;
            }
            target_ep.allow_private_lan = allow_lan;
            target_ep
        },
        guard: guard_module,
        tcp,
        udp_proxy,
        udp_idle_override: (spec.udp_idle_timeout_secs != 0)
            .then(|| Duration::from_secs(u64::from(spec.udp_idle_timeout_secs))),
    };
    Ok((Arc::new(rule), hops, spec.listen_port_start))
}

fn compile_sni(
    spec: &RuleSpec,
    protocol: Protocol,
) -> Result<Option<relvo_core::peek::SniPolicy>, String> {
    use relvo_proto::v1::MatcherType;
    let matcher = match MatcherType::try_from(spec.matcher_type) {
        Ok(MatcherType::TlsSni) if spec.hops.is_empty() => Some(spec.match_sni.as_str()),
        Ok(MatcherType::Port | MatcherType::Unspecified) if spec.match_sni.is_empty() => None,
        _ => return Err("invalid SNI matcher or tunnel mode".to_owned()),
    };
    let (allow, deny): (&[String], &[String]) = spec.guard.as_ref().map_or((&[], &[]), |g| {
        (g.sni_whitelist.as_slice(), g.sni_blacklist.as_slice())
    });
    let policy = relvo_core::peek::SniPolicy::compile(matcher, allow, deny)?;
    if policy.is_some() && (protocol != Protocol::Tcp || spec.targets.len() != 1) {
        return Err("SNI requires one TCP target".to_owned());
    }
    Ok(policy)
}

struct CompiledGuard {
    module: GuardModule,
    extension: Option<Arc<dyn relvo_core::guard::FlowPolicy>>,
}

fn compile_guard(
    spec: &RuleSpec,
    rule_id: Uuid,
    protocol: Protocol,
    occupancy: Arc<GuardOccupancy>,
    cache: &RuleCache,
) -> Result<CompiledGuard, String> {
    let guard = spec.guard.as_ref();
    let (src_allow, src_deny): (&[String], &[String]) = guard.map_or((&[], &[]), |g| {
        (g.src_allow_cidrs.as_slice(), g.src_deny_cidrs.as_slice())
    });
    let sources = SourceIpPolicy::parse(src_allow, src_deny)
        .map_err(|error| format!("invalid guard source policy: {error}"))?;
    let rate = spec.rate_limit.as_ref();
    let nonzero_u32 = |value: u32| std::num::NonZeroU32::new(value);
    let max_concurrent = nonzero_u32(guard.map_or(0, |g| g.max_concurrent_conns))
        .or_else(|| nonzero_u32(rate.map_or(0, |r| r.max_conns)));
    let mut guard_module = GuardModule::with_occupancy(
        sources,
        GuardConfig {
            max_concurrent,
            max_concurrent_per_ip: nonzero_u32(guard.map_or(0, |g| g.max_concurrent_per_ip)),
        },
        occupancy,
    );
    if let Some(log) = cache
        .source_audit
        .as_ref()
        .filter(|log| log.includes(rule_id))
    {
        guard_module.set_source_observer(rule_id, log.clone());
    }
    let mut extension = None;
    if let Some(guard) = guard {
        for (key, data) in &guard.pro_extensions {
            if let Some(provider) = cache.flow.as_deref().filter(|p| p.capability() == key) {
                extension = Some(provider.policy(rule_id, data)?);
            } else if let Some(provider) = cache
                .inspection
                .as_deref()
                .filter(|p| p.capability() == key)
            {
                guard_module =
                    guard_module.with_inspector(provider.policy(rule_id, protocol, data)?);
            } else {
                return Err("unsupported guard policy".into());
            }
        }
    }
    Ok(CompiledGuard {
        module: guard_module,
        extension,
    })
}

fn build_guard_tcp_udp(
    spec: &RuleSpec,
    rule_id: Uuid,
    protocol: Protocol,
    params: &CompileParams<'_>,
    occupancy: Arc<GuardOccupancy>,
    cache: &mut RuleCache,
) -> Result<(Arc<GuardModule>, TcpConfig, UdpProxyConfig), String> {
    let guard = spec.guard.as_ref();
    let rate = spec.rate_limit.as_ref();
    let CompiledGuard {
        module: mut guard_module,
        extension,
    } = compile_guard(spec, rule_id, protocol, occupancy, cache)?;
    let sni_policy = compile_sni(spec, protocol)?;
    // Plumbed into `TcpConfig::peek_first_chunk_timeout` below (`0` +
    // the zero `Duration` selects the core 3s default there).
    let peek_timeout_ms = guard.map_or(0, |g| g.peek_timeout_ms);
    let peek = PeekPolicy {
        block_bt: guard.is_some_and(|g| g.block_http_bittorrent),
        block_plain_http: guard.is_some_and(|g| g.block_plain_http),
        allow_http_websocket: guard.is_some_and(|g| g.allow_http_websocket),
        require_tls: guard.is_some_and(|g| g.require_tls || g.reject_empty_sni),
        reject_empty_sni: guard.is_some_and(|g| g.reject_empty_sni),
    };
    // Signed entries must be explicit CIDRs. Match IPv4-mapped proxies
    // using the same canonical networks as the source admission guard.
    let trusted_proxies = spec
        .trusted_proxies
        .iter()
        .map(|entry| {
            if !entry.contains('/') {
                return Err("trusted_proxies requires explicit CIDR notation".to_owned());
            }
            relvo_core::guard::parse_source_network(entry)
                .map_err(|_| "invalid trusted_proxies entry".to_owned())
        })
        .collect::<Result<Vec<_>, String>>()?;
    let modes = ProxyModes::from_spec(spec)?;
    let udp_proxy = UdpProxyConfig {
        trusted_proxies: modes.udp_in.then(|| trusted_proxies.clone()),
        send_v2: modes.udp_out,
    };
    let (rate_up_bytes_per_sec, rate_down_bytes_per_sec) =
        rate.map_or((0, 0), relvo_proto::v1::RateLimitSpec::byte_rates);
    let burst = usize::try_from(rate.map_or(0, |r| r.burst_bytes)).unwrap_or(0);
    let tcp = TcpConfig {
        rule_id,
        proxy_mode: modes.tcp_in,
        outbound_proxy_mode: modes.tcp_out,
        trusted_proxies,
        peek,
        peek_for_sni: sni_policy.is_some(),
        sni_policy: sni_policy.map(Arc::new),
        peek_first_chunk_timeout: Duration::from_millis(u64::from(peek_timeout_ms)),
        direct_options: params.direct_options,
        direct_targets: (spec.targets.len() > 1)
            .then(|| direct::compile(spec).map(Arc::new))
            .transpose()?,
        idle_timeout: (spec.tcp_idle_timeout_secs != 0)
            .then(|| Duration::from_secs(u64::from(spec.tcp_idle_timeout_secs))),
        rate_up_bytes_per_sec,
        rate_down_bytes_per_sec,
        rate_burst_bytes: burst,
        rate_buckets: None,
        metrics: Some((params.metrics_for)(rule_id)),
    };
    // Publish the signed owner rate only after validating the entire rule.
    let rates = rate.map_or([0, 0], |r| {
        [r.user_upload_bytes_per_sec, r.user_download_bytes_per_sec]
    });
    // Attach even an unlimited owner to let the first signed cap reach live TCP.
    let policy = match Uuid::parse_str(&spec.user_id) {
        Ok(user) if !user.is_nil() => Some(cache.users.policy(user, rule_id, rates, extension)),
        _ if rates != [0, 0] => return Err("user rate lacks a signed owner".into()),
        _ => extension,
    };
    if let Some(policy) = policy {
        guard_module = guard_module.with_flow_policy(policy);
    }
    Ok((Arc::new(guard_module), tcp, udp_proxy))
}

/// Compile every rule in a generation, reusing cached
/// `Arc<Rule>`s for unchanged policy (see [`RuleCache`]). An engine rule's
/// version is its last material config generation; ACKs carry the wire row version.
/// Inactive rules are reported `SkippedInactive` and omitted
/// from the engine desired set. Cache entries absent from this
/// generation are pruned before returning.
#[must_use]
pub fn compile_snapshot(
    snapshot: &Snapshot,
    params: &CompileParams<'_>,
    cache: &mut RuleCache,
) -> CompiledSnapshot {
    // This lower-level helper has no local identity or receiving policy.
    // A signed assignment must go through the runtime's role-aware path.
    compile_snapshot_checked(snapshot, params, cache, false, |_, spec| {
        if !spec.hops.is_empty() || spec.tunnel_assignment.is_some() {
            Disposition::Reject("signed tunnel role requires a local identity")
        } else {
            Disposition::Ingress
        }
    })
}

pub(super) enum Disposition {
    Ingress,
    Receiver,
    Reject(&'static str),
}

pub(super) fn compile_snapshot_checked(
    snapshot: &Snapshot,
    params: &CompileParams<'_>,
    cache: &mut RuleCache,
    direct_selector: bool,
    disposition: impl Fn(Uuid, &RuleSpec) -> Disposition,
) -> CompiledSnapshot {
    cache.enter_epoch(&snapshot.cluster_epoch);
    let mut rules = Vec::new();
    let mut routes = HashMap::new();
    let mut outcomes = Vec::new();
    let mut desired = HashSet::new();
    for (rule_id, spec) in &snapshot.rules {
        if spec.lifecycle_state != i32::from(RouteLifecycleState::Active) {
            outcomes.push(RuleCompileOutcome {
                rule_id: *rule_id,
                version: spec.version,
                status: CompileStatus::SkippedInactive,
                actual_listen_port: 0,
            });
            continue;
        }
        let policy = snapshot.egress.get(rule_id);
        let mut direct_options = params.direct_options;
        let placement = match direct::configure(spec, policy, direct_selector, &mut direct_options)
        {
            Ok(()) => disposition(*rule_id, spec),
            Err(reason) => Disposition::Reject(reason),
        };
        let local_status = match placement {
            Disposition::Ingress => None,
            Disposition::Receiver => Some(CompileStatus::Applied),
            Disposition::Reject(message) => Some(CompileStatus::Failed(message.to_owned())),
        };
        if let Some(status) = local_status {
            outcomes.push(RuleCompileOutcome {
                rule_id: *rule_id,
                version: spec.version,
                status,
                actual_listen_port: 0,
            });
            continue;
        }
        if let Some((rule, hops)) = cache.get(*rule_id, spec, direct_options.bind_ip) {
            desired.insert(*rule_id);
            routes.insert(*rule_id, hops.clone());
            rules.push(rule.clone());
            outcomes.push(RuleCompileOutcome {
                rule_id: *rule_id,
                version: spec.version,
                status: CompileStatus::Applied,
                actual_listen_port: spec.listen_port_start,
            });
            continue;
        }
        let occupancy = cache.occupancy_for(*rule_id);
        let params = CompileParams {
            direct_options,
            metrics_for: params.metrics_for,
        };
        match compile_rule(spec, snapshot.config_version, &params, occupancy, cache) {
            Ok((rule, hops, actual_port)) => {
                desired.insert(*rule_id);
                cache.insert(*rule_id, spec, (rule.clone(), hops.clone()));
                routes.insert(*rule_id, hops);
                rules.push(rule);
                outcomes.push(RuleCompileOutcome {
                    rule_id: *rule_id,
                    version: spec.version,
                    status: CompileStatus::Applied,
                    actual_listen_port: actual_port,
                });
            }
            Err(message) => outcomes.push(RuleCompileOutcome {
                rule_id: *rule_id,
                version: spec.version,
                status: CompileStatus::Failed(message),
                actual_listen_port: 0,
            }),
        }
    }
    cache.retain(&desired);
    CompiledSnapshot {
        rules,
        routes,
        outcomes,
    }
}
