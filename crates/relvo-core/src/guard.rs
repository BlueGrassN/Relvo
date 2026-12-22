use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use async_trait::async_trait;
use ipnet::IpNet;
use relvo_proto::v1::{EgressRulePolicy, RouteLifecycleState};
use thiserror::Error;
pub use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::dns::is_ssrf_forbidden_ip;
use crate::traits::{ConnPermit, TrafficInterceptor};
use crate::types::{ConnectionContext, CoreError};

mod occupancy;
mod users;
pub use users::UserBudgets;

pub use occupancy::{GuardOccupancy, GuardPermit, MAX_TRACKED_IPS};

#[derive(Error, PartialEq, Eq)]
pub enum GuardError {
    #[error("invalid source IP or CIDR: {0}")]
    InvalidSourceNetwork(String),
    #[error("source denied by policy")]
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

// Source addresses are available to the typed caller, never to routine
// error reports, including the Debug chain of a wrapping error.
impl std::fmt::Debug for GuardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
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

/// Parse an address as the data plane sees it, including IPv4-mapped IPv6.
pub fn parse_source_network(entry: &str) -> Result<IpNet, GuardError> {
    let invalid = || GuardError::InvalidSourceNetwork(entry.to_owned());
    let network: IpNet = if entry.contains('/') {
        entry.parse().map_err(|_| invalid())?
    } else {
        IpNet::from(entry.parse::<IpAddr>().map_err(|_| invalid())?)
    };
    Ok(relvo_transport::proxy_proto::canonical_network(network))
}

/// Optional concurrency limits for `GuardModule`. `None` leaves that tier
/// unbounded (the global tracked-IP table bound below still applies).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuardConfig {
    pub max_concurrent: Option<NonZeroU32>,
    pub max_concurrent_per_ip: Option<NonZeroU32>,
}

/// Optional application policy shared by the rule's admission and pacing paths.
/// The caller retains the returned permit until the flow or association ends.
#[async_trait]
pub trait FlowPolicy: Send + Sync + std::fmt::Debug {
    fn unlimited(&self, _upload: bool) -> bool {
        false
    }

    /// Opt in only when a live UDP association has no revocation, activity
    /// or reply callbacks and neither direction needs a per-packet debit.
    /// Admission and policy replacement still run for each association.
    fn allows_udp_batch(&self) -> bool {
        false
    }

    async fn admit(&self, ip: IpAddr, datagram: bool) -> Result<Box<dyn ConnPermit>, CoreError>;

    /// Debit at least one and at most `bytes`. Exact requests debit the entire block.
    async fn debit(&self, upload: bool, bytes: usize, exact: bool) -> usize;

    /// Return unused capacity from a partial I/O reservation.
    fn refund(&self, upload: bool, bytes: usize);
}

/// Local adapter for listeners delivered by an operator-provided socket backend.
/// Only the destination port of a signed, direct target may be adjusted.
pub trait ListenerAdapter: std::fmt::Debug + Send + Sync {
    fn configure_tcp(&self, socket: &std::net::TcpListener) -> std::io::Result<()>;
    fn configure_udp(&self, socket: &std::net::UdpSocket) -> std::io::Result<()>;
    fn local_tcp(&self, stream: &tokio::net::TcpStream) -> std::io::Result<std::net::SocketAddr>;
    fn read_udp(
        &self,
        socket: &tokio::net::UdpSocket,
        buffer: &mut [u8],
    ) -> std::io::Result<(usize, std::net::SocketAddr, std::net::SocketAddr)>;
    fn reply_socket(
        &self,
        listener: &Arc<tokio::net::UdpSocket>,
        local: std::net::SocketAddr,
    ) -> std::io::Result<Arc<tokio::net::UdpSocket>>;
    fn target_port(&self, destination: std::net::SocketAddr, base: u16) -> std::io::Result<u16>;
}

/// Synchronous ingress decisions based on a prepared local policy. The
/// packet path must never wait for an external resolver or control request.
pub trait Inspector: std::fmt::Debug + Send + Sync {
    fn allows_source(&self, ip: IpAddr) -> bool;
    /// Return None to request the next bytes of the bounded TCP prefix.
    /// If no bytes are needed, return a decision on the initial empty slice.
    fn allows_prefix(&self, ctx: &ConnectionContext, prefix: &[u8]) -> Option<bool>;
}

/// Optional local observer of newly granted TCP or UDP ingress permits.
/// No socket, payload, credentials, or destination are available here.
pub trait SourceObserver: std::fmt::Debug + Send + Sync {
    fn admitted(&self, rule: Uuid, source: IpAddr, datagram: bool);
}

/// Community ingress interceptor: immutable policy paired with live permit counts.
/// Updated policies can share the previous count ledger without relaxing either limit.
#[derive(Debug, Default)]
pub struct GuardModule {
    sources: SourceIpPolicy,
    config: GuardConfig,
    occupancy: Arc<GuardOccupancy>,
    pub(crate) policy: Option<Arc<dyn FlowPolicy>>,
    pub(crate) listener: Option<Arc<dyn ListenerAdapter>>,
    inspector: Option<Arc<dyn Inspector>>,
    observer: Option<(Uuid, Arc<dyn SourceObserver>)>,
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
            policy: None,
            inspector: None,
            observer: None,
            listener: None,
        }
    }

    pub fn set_source_observer(&mut self, rule: Uuid, observer: Arc<dyn SourceObserver>) {
        self.observer = Some((rule, observer));
    }

    pub fn set_listener(&mut self, listener: Arc<dyn ListenerAdapter>) {
        self.listener = Some(listener);
    }

    #[must_use]
    pub fn with_inspector(mut self, inspector: Arc<dyn Inspector>) -> Self {
        self.inspector = Some(inspector);
        self
    }

    #[must_use]
    pub fn with_flow_policy(mut self, policy: Arc<dyn FlowPolicy>) -> Self {
        self.policy = Some(policy);
        self
    }

    pub(crate) async fn admit(&self, ip: IpAddr, datagram: bool) -> Result<GuardPermit, CoreError> {
        let mut permit = self.try_acquire_ip(ip)?;
        if let Some(policy) = &self.policy {
            permit.extra = Some(policy.admit(ip.to_canonical(), datagram).await?);
        }
        if let Some((rule, observer)) = &self.observer {
            observer.admitted(*rule, ip.to_canonical(), datagram);
        }
        Ok(permit)
    }

    pub(crate) fn same_policy(&self, other: &Self) -> bool {
        if !match (&self.listener, &other.listener) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        } {
            return false;
        }
        match (&self.policy, &other.policy) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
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
        let ip = ip.to_canonical();
        self.sources.check(ip)?;
        if self
            .inspector
            .as_ref()
            .is_some_and(|inspector| !inspector.allows_source(ip))
        {
            return Err(GuardError::SourceDenied(ip));
        }
        Ok(())
    }

    /// Acquires a permit for one canonical source IP without I/O. Enforces
    /// the global limit, the optional per-IP limit, and the bounded tracked
    /// IP table (a new IP beyond `MAX_TRACKED_IPS` fails closed). Keep the
    /// permit for the connection or UDP session lifetime; dropping it
    /// decrements both the global and the per-IP count.
    pub fn try_acquire_ip(&self, ip: IpAddr) -> Result<GuardPermit, GuardError> {
        let ip = ip.to_canonical();
        self.check_source(ip)?;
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
    fn listener(&self) -> Option<&dyn ListenerAdapter> {
        self.listener.as_deref()
    }
    fn inspector(&self) -> Option<&dyn Inspector> {
        self.inspector.as_deref()
    }

    async fn check_and_acquire(
        &self,
        ctx: &ConnectionContext,
        _first_packet: Option<&[u8]>,
    ) -> Result<Box<dyn ConnPermit>, CoreError> {
        Ok(Box::new(
            self.admit(
                ctx.client_addr,
                ctx.protocol == relvo_proto::v1::Protocol::Udp,
            )
            .await?,
        ))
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
