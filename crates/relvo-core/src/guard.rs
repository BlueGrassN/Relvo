use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use async_trait::async_trait;
use ipnet::IpNet;
use relvo_proto::v1::{EgressRulePolicy, RouteLifecycleState};
use thiserror::Error;
use uuid::Uuid;

use crate::dns::is_ssrf_forbidden_ip;
use crate::traits::{ConnPermit, TrafficInterceptor};
use crate::types::{ConnectionContext, CoreError};

mod occupancy;

pub use occupancy::{GuardOccupancy, GuardPermit, MAX_TRACKED_IPS};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GuardError {
    #[error("invalid source IP or CIDR: {0}")]
    InvalidSourceNetwork(String),
    #[error("source IP {0} denied by policy")]
    SourceDenied(IpAddr),
    #[error("connection limit reached")]
    ConnectionLimitReached,
    #[error("hop TTL exhausted")]
    HopTtlExhausted,
    #[error("egress rule {0} not found")]
    UnknownEgressRule(Uuid),
    #[error("local egress policy does not match rule {0}")]
    EgressRuleMismatch(Uuid),
    #[error("egress rule {0} is inactive")]
    InactiveEgressRule(Uuid),
    #[error("destination IP {0} blocked by SSRF policy")]
    BlockedAddress(IpAddr),
    #[error("outbound port 25 is blocked")]
    Port25Blocked,
    #[error("destination port 0 is invalid")]
    ZeroDestinationPort,
}

impl From<GuardError> for CoreError {
    fn from(error: GuardError) -> Self {
        match error {
            GuardError::BlockedAddress(_)
            | GuardError::Port25Blocked
            | GuardError::ZeroDestinationPort => Self::BlockedTarget(error.to_string()),
            GuardError::UnknownEgressRule(id) => Self::RouteNotFound(id),
            _ => Self::PolicyDenied(error.to_string()),
        }
    }
}

/// Source policy evaluated against the effective client IP after trusted proxy handling.
/// A deny match takes precedence. An empty allow list permits any source outside the deny list.
/// IPv4 and IPv4-mapped IPv6 peers share one policy. An IPv6 allow rule applies
/// to those peers only if it is within `::ffff:0:0/96`. IPv6 deny rules that cover
/// the mapped range, including `::/0`, also deny those peers.
#[derive(Debug, Default)]
pub struct SourceIpPolicy {
    allow: Vec<IpNet>,
    deny: Vec<IpNet>,
}

impl SourceIpPolicy {
    /// Parses configured CIDRs and IP literals once. A literal matches a single host.
    pub fn parse<T: AsRef<str>>(allow: &[T], deny: &[T]) -> Result<Self, GuardError> {
        let parse = |entries: &[T]| {
            entries
                .iter()
                .map(|entry| parse_source_network(entry.as_ref()))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            allow: parse(allow)?,
            deny: parse(deny)?,
        })
    }

    pub fn check(&self, source: IpAddr) -> Result<(), GuardError> {
        let source = source.to_canonical();
        let allowed = self.allow.is_empty() || self.allow.iter().any(|net| net.contains(&source));
        let mapped = match source {
            IpAddr::V4(ip) => Some(IpAddr::V6(ip.to_ipv6_mapped())),
            IpAddr::V6(_) => None,
        };
        if allowed
            && !self
                .deny
                .iter()
                .any(|net| net.contains(&source) || mapped.is_some_and(|ip| net.contains(&ip)))
        {
            Ok(())
        } else {
            Err(GuardError::SourceDenied(source))
        }
    }
}

fn parse_source_network(entry: &str) -> Result<IpNet, GuardError> {
    let invalid = || GuardError::InvalidSourceNetwork(entry.to_owned());
    let network: IpNet = if entry.contains('/') {
        entry.parse().map_err(|_| invalid())?
    } else {
        IpNet::from(entry.parse::<IpAddr>().map_err(|_| invalid())?)
    };
    // A CIDR contained within the mapped IPv6 range denotes the same IPv4 network.
    if let IpNet::V6(v6) = network
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.network().to_ipv4_mapped()
    {
        return IpNet::new(IpAddr::V4(v4), v6.prefix_len() - 96).map_err(|_| invalid());
    }
    Ok(network)
}

/// Optional concurrency limits for `GuardModule`. `None` leaves that tier
/// unbounded (the global tracked-IP table bound below still applies).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuardConfig {
    pub max_concurrent: Option<NonZeroU32>,
    pub max_concurrent_per_ip: Option<NonZeroU32>,
}

/// Community ingress interceptor: immutable policy paired with live permit counts.
/// Updated policies can share the previous count ledger without relaxing either limit.
#[derive(Debug, Default)]
pub struct GuardModule {
    sources: SourceIpPolicy,
    config: GuardConfig,
    occupancy: Arc<GuardOccupancy>,
}

impl GuardModule {
    #[must_use]
    pub fn new(sources: SourceIpPolicy, max_concurrent: Option<NonZeroU32>) -> Self {
        Self::with_config(
            sources,
            GuardConfig {
                max_concurrent,
                max_concurrent_per_ip: None,
            },
        )
    }

    #[must_use]
    pub fn with_config(sources: SourceIpPolicy, config: GuardConfig) -> Self {
        Self::with_occupancy(sources, config, Arc::default())
    }

    /// Apply this policy's limits against permits held by every generation in `occupancy`.
    #[must_use]
    pub fn with_occupancy(
        sources: SourceIpPolicy,
        config: GuardConfig,
        occupancy: Arc<GuardOccupancy>,
    ) -> Self {
        Self {
            sources,
            config,
            occupancy,
        }
    }

    #[must_use]
    pub(crate) fn shares_occupancy(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.occupancy, &other.occupancy)
    }

    /// Sets the optional per-source-IP concurrent permit limit.
    #[must_use]
    pub fn with_per_ip_limit(mut self, limit: Option<NonZeroU32>) -> Self {
        self.config.max_concurrent_per_ip = limit;
        self
    }

    #[must_use]
    pub fn max_concurrent_per_ip(&self) -> Option<NonZeroU32> {
        self.config.max_concurrent_per_ip
    }

    /// Checks only the source-IP policy (allow/deny lists) without
    /// acquiring a permit or consuming quota. Callers that may evict a
    /// live session to make room must run this first, so a packet from
    /// a denied source can never displace an admitted session.
    pub fn check_source(&self, ip: IpAddr) -> Result<(), GuardError> {
        self.sources.check(ip)
    }

    /// Acquires a permit for one canonical source IP without I/O. Enforces
    /// the global limit, the optional per-IP limit, and the bounded tracked
    /// IP table (a new IP beyond `MAX_TRACKED_IPS` fails closed). Keep the
    /// permit for the connection or UDP session lifetime; dropping it
    /// decrements both the global and the per-IP count.
    pub fn try_acquire_ip(&self, ip: IpAddr) -> Result<GuardPermit, GuardError> {
        let ip = ip.to_canonical();
        self.sources.check(ip)?;
        self.occupancy.acquire(ip, self.config)
    }

    #[must_use]
    pub fn active_connections(&self) -> u32 {
        self.occupancy.active_connections()
    }

    #[must_use]
    pub fn active_connections_for_ip(&self, ip: IpAddr) -> u32 {
        self.occupancy.active_connections_for_ip(ip)
    }

    #[must_use]
    pub fn tracked_ips(&self) -> u32 {
        self.occupancy.tracked_ips()
    }
}

#[async_trait]
impl TrafficInterceptor for GuardModule {
    async fn check_and_acquire(
        &self,
        ctx: &ConnectionContext,
        _first_packet: Option<&[u8]>,
    ) -> Result<Box<dyn ConnPermit>, CoreError> {
        Ok(Box::new(self.try_acquire_ip(ctx.client_addr)?))
    }
}

/// Consumes one RV hop on receipt. A zero result allows final egress processing.
pub fn decrement_hop_ttl(hop_ttl: u8) -> Result<u8, GuardError> {
    hop_ttl.checked_sub(1).ok_or(GuardError::HopTtlExhausted)
}

/// When the frame has another hop, check the decremented TTL before dialing the relay.
pub fn check_relay_hop_ttl(remaining_ttl: u8) -> Result<(), GuardError> {
    if remaining_ttl == 0 {
        return Err(GuardError::HopTtlExhausted);
    }
    Ok(())
}

/// Checks the RV rule ID against the locally configured egress policy.
pub fn check_egress_rule(
    rule_id: Uuid,
    policy: Option<&EgressRulePolicy>,
) -> Result<(), GuardError> {
    let policy = policy
        .filter(|_| !rule_id.is_nil())
        .ok_or(GuardError::UnknownEgressRule(rule_id))?;
    if Uuid::parse_str(&policy.rule_id).ok() != Some(rule_id) {
        return Err(GuardError::EgressRuleMismatch(rule_id));
    }
    if policy.lifecycle_state != i32::from(RouteLifecycleState::Active) {
        return Err(GuardError::InactiveEgressRule(rule_id));
    }
    Ok(())
}

/// Validates one resolved address immediately before a final-target TCP dial or UDP send.
/// Use the returned address directly. The LAN allowance comes from the local outbound policy.
pub fn validate_resolved_endpoint(
    addr: SocketAddr,
    allow_private_lan: bool,
) -> Result<SocketAddr, GuardError> {
    match addr.port() {
        0 => return Err(GuardError::ZeroDestinationPort),
        25 => return Err(GuardError::Port25Blocked),
        _ => {}
    }

    // Single shared SSRF implementation (dns::is_ssrf_forbidden_ip), which
    // also covers the cloud-metadata addresses in both LAN modes.
    let ip = addr.ip().to_canonical();
    if is_ssrf_forbidden_ip(&ip, allow_private_lan) {
        return Err(GuardError::BlockedAddress(ip));
    }

    if ip == addr.ip() {
        Ok(addr)
    } else {
        Ok(SocketAddr::new(ip, addr.port()))
    }
}
