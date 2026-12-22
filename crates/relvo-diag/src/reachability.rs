use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use relvo_core::dns::{DnsError, DnsResolver, normalize_target_host, valid_target_host};
use relvo_core::guard::{check_egress_rule, validate_resolved_endpoint};
use relvo_core::metrics::RuleMetrics;
use relvo_core::sockopt::{SocketOptions, connect_tcp};
use relvo_core::tunnel_server::EgressPolicy;
use relvo_core::{CoreError, RouteDecision, TargetEndpoint, TunnelSession};
use relvo_proto::v1::{
    DiagSegmentResult, DnsPolicy, ReachabilityProbeRequest, ReachabilityProbeResult,
};
use relvo_transport::frame::{FrameCmd, MAX_TARGET_LEN, RvFrameHeader};
use std::sync::Arc;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::time::Instant;

use crate::tcping::within;

pub(crate) fn denied() -> CoreError {
    CoreError::PolicyDenied("unapproved diagnostic scope or limits".into())
}

pub(crate) fn require(approved: bool) -> Result<(), CoreError> {
    approved.then_some(()).ok_or_else(denied)
}

pub(crate) const MAX_ID_LEN: usize = 128;

/// Shared validation for diagnostic identifiers (`probe_id`, throughput `task_id`):
/// bounded length, non-blank, and no control characters.
pub(crate) fn require_valid_id(id: &str) -> Result<(), CoreError> {
    require(id.len() <= MAX_ID_LEN && !id.trim().is_empty() && !id.chars().any(char::is_control))
}

/// Format a `host:port` authority, bracketing only a real IPv6 literal.
/// An already-bracketed IPv6 host (`[::1]`) is not bracketed a second time;
/// hostnames and IPv4 literals are used unchanged.
pub(crate) fn authority(host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{bare}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Validate the per-operation timeout of a diagnostic request.
/// ```
/// use relvo_diag::reachability::probe_timeout;
/// assert!(matches!(probe_timeout(250), Ok(t) if t.as_millis() == 250));
/// assert!(probe_timeout(15_001).is_err());
/// ```
pub fn probe_timeout(ms: u32) -> Result<Duration, CoreError> {
    require((1..=15_000).contains(&ms))?;
    Ok(Duration::from_millis(ms.into()))
}

/// Supplied with the verified peer node ID by the application's authentication layer.
/// Incoming carries the address of that accepted connection for the W3 policy callback.
pub enum AuthenticatedLeg<'a> {
    Outgoing(&'a dyn TunnelSession),
    Incoming(SocketAddr),
}

/// One active diagnostic per node, followed by a cooldown. Share this gate
/// across every [`DiagnosticScope::bind_with_gate`] call on the node.
pub struct DiagnosticGate {
    cooldown_until: Arc<Mutex<Option<std::time::Instant>>>,
    cooldown: Duration,
}

impl DiagnosticGate {
    #[must_use]
    pub fn new() -> Self {
        Self::with_cooldown(Duration::from_millis(500))
    }

    #[must_use]
    pub fn with_cooldown(cooldown: Duration) -> Self {
        Self {
            cooldown_until: Arc::new(Mutex::new(None)),
            cooldown,
        }
    }

    pub fn try_acquire(&self) -> Result<DiagnosticPermit, CoreError> {
        let cooldown_until = self
            .cooldown_until
            .clone()
            .try_lock_owned()
            .map_err(|_| CoreError::PolicyDenied("diagnostic already active".into()))?;
        if cooldown_until.is_some_and(|until| std::time::Instant::now() < until) {
            return Err(CoreError::PolicyDenied("diagnostic cooldown active".into()));
        }
        Ok(DiagnosticPermit {
            cooldown_until,
            cooldown: self.cooldown,
        })
    }
}

impl Default for DiagnosticGate {
    fn default() -> Self {
        Self::new()
    }
}

/// Holds the node gate until the diagnostic finishes or is cancelled.
pub struct DiagnosticPermit {
    cooldown_until: OwnedMutexGuard<Option<std::time::Instant>>,
    cooldown: Duration,
}

impl Drop for DiagnosticPermit {
    fn drop(&mut self) {
        // Publish the cooldown before releasing the same lock used for admission.
        *self.cooldown_until = Some(std::time::Instant::now() + self.cooldown);
    }
}

pub struct DiagnosticScope<'a> {
    pub(crate) target: &'a TargetEndpoint,
    pub(crate) segment: DiagSegmentResult,
    pub(crate) metrics: &'a RuleMetrics,
    frame: RvFrameHeader,
    leg: AuthenticatedLeg<'a>,
    final_egress: bool,
    pub(crate) gate: &'a DiagnosticGate,
}

impl<'a> DiagnosticScope<'a> {
    /// Bind a scope to the node's shared gate. Drop the scope on session or policy expiry.
    pub fn bind_with_gate(
        route: &'a RouteDecision,
        ingress: &str,
        local: &str,
        verified_peer: &str,
        leg: AuthenticatedLeg<'a>,
        gate: &'a DiagnosticGate,
        metrics: &'a RuleMetrics,
    ) -> Result<Self, CoreError> {
        let target = route.target.as_ref().ok_or_else(denied)?;
        let (host, port) = (&target.host, target.port);
        // Single source of truth for host syntax and normalization lives in
        // relvo-core (`valid_target_host` / `normalize_target_host`): DNS
        // label rules, IP literals, trailing-dot removal and ASCII case
        // folding are not reimplemented here. An already-bracketed IPv6
        // host is validated by its bare literal.
        let bare_host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        require(valid_target_host(bare_host) && port != 0)?;
        let authority = authority(&normalize_target_host(bare_host), port);
        require(!route.rule_id.is_nil() && (1..=3).contains(&route.hops.len()))?;
        require(authority.len() <= MAX_TARGET_LEN)?;
        let parse_id = |id: &str| id.parse().map_err(|_| denied());
        let mut nodes = vec![parse_id(ingress)?];
        for hop in &route.hops {
            require(!hop.node_id.is_nil() && !nodes.contains(&hop.node_id))?;
            nodes.push(hop.node_id);
        }
        require(!nodes[0].is_nil())?;
        let (from, to) = match leg {
            AuthenticatedLeg::Outgoing(s) if !s.is_multiplexed() && s.remote_addr().is_some() => {
                (local, verified_peer)
            }
            AuthenticatedLeg::Incoming(_) => (verified_peer, local),
            AuthenticatedLeg::Outgoing(_) => return Err(denied()),
        };
        let edge = [parse_id(from)?, parse_id(to)?];
        let (index, _) = (0_u32..)
            .zip(nodes.windows(2))
            .find(|(_, pair)| *pair == edge)
            .ok_or_else(denied)?;
        Ok(Self {
            target,
            segment: DiagSegmentResult {
                hop_index: index,
                from_node_id: edge[0].to_string(),
                to_label: edge[1].to_string(),
                ..Default::default()
            },
            metrics,
            frame: RvFrameHeader {
                flags: 0,
                hop_ttl: 1,
                rule_id: route.rule_id,
                cmd: FrameCmd::DiagEcho,
                plan: None,
                target: authority,
                grant: None,
            },
            final_egress: matches!(leg, AuthenticatedLeg::Incoming(_))
                && index as usize + 1 == route.hops.len(),
            leg,
            gate,
        })
    }

    pub fn acquire(&self) -> Result<DiagnosticPermit, CoreError> {
        self.gate.try_acquire()
    }

    pub fn outgoing(&self) -> Result<&dyn TunnelSession, CoreError> {
        match self.leg {
            AuthenticatedLeg::Outgoing(s) => Ok(s),
            AuthenticatedLeg::Incoming(_) => Err(denied()),
        }
    }

    pub fn header(&self, cmd: FrameCmd) -> Result<RvFrameHeader, CoreError> {
        require(matches!(cmd, FrameCmd::DiagEcho | FrameCmd::DiagThroughput))?;
        Ok(RvFrameHeader {
            cmd,
            ..self.frame.clone()
        })
    }

    /// Check the actual peer and complete header after W3 consumed the single authorized hop.
    pub fn authorize_frame(
        &self,
        peer: SocketAddr,
        frame: &RvFrameHeader,
        cmd: FrameCmd,
    ) -> Result<(), CoreError> {
        let mut expected = self.header(cmd)?;
        expected.hop_ttl = 0;
        let peer_matches = matches!(self.leg, AuthenticatedLeg::Incoming(p) if p == peer);
        require(peer_matches && *frame == expected)
    }

    pub(crate) fn check_target(&self, host: &str, port: u32) -> Result<(), CoreError> {
        require(host == self.target.host && port == u32::from(self.target.port))
    }

    pub async fn reachability(
        &self,
        req: &ReachabilityProbeRequest,
        policy: &EgressPolicy,
        dns: &DnsResolver,
    ) -> Result<ReachabilityProbe, CoreError> {
        use DnsPolicy::{Ipv4Only, Ipv6Only, Unspecified};
        let deadline = Instant::now() + probe_timeout(req.timeout_ms)?;
        require_valid_id(&req.probe_id)?;
        require(self.final_egress)?;
        self.check_target(&req.host, req.port)?;
        let (target, rule) = (&policy.target, &policy.rule);
        self.check_target(&target.host, target.port.into())?;
        check_egress_rule(self.frame.rule_id, Some(rule))?;
        let egress = match target.dns_policy {
            Unspecified => DnsPolicy::try_from(rule.default_dns_policy).map_err(|_| denied())?,
            explicit => explicit,
        };
        let family = match (self.target.dns_policy, egress) {
            (Ipv4Only, Ipv6Only) | (Ipv6Only, Ipv4Only) => return Err(denied()),
            (strict @ (Ipv4Only | Ipv6Only), _) => strict,
            (_, effective) => effective,
        };
        let lan = target.allow_private_lan
            && self.target.allow_private_lan
            && rule.guard.as_ref().is_none_or(|g| !g.block_ssrf_private);
        let opts = SocketOptions {
            bind_ip: policy.egress_bind_ip.map(|ip| ip.to_canonical()),
            ..Default::default()
        };
        let _permit = self.acquire()?;
        let mut report = ReachabilityProbe::default();
        report.result.probe_id.clone_from(&req.probe_id);
        let measure = async {
            const MAX_ANSWERS: usize = 8;
            let start = Instant::now();
            let lookup = dns.resolve_and_validate(&target.host, target.port, family, lan, true);
            let (answers, resolved) = within(deadline, lookup).await?;
            let named = target.host.parse::<IpAddr>().is_err();
            if named && !matches!(answers, Err(DnsError::Port25Blocked)) {
                report.dns_elapsed = Some(resolved - start);
            }
            let mut last = denied();
            let candidates = answers.map_err(std::io::Error::other)?;
            for addr in candidates.into_iter().take(MAX_ANSWERS) {
                let start = Instant::now();
                let dial = async {
                    let addr = validate_resolved_endpoint(addr, lan)?;
                    connect_tcp(addr, &opts).await?;
                    Ok(addr)
                };
                let (connected, at) = within(deadline, dial).await?;
                match connected {
                    Ok(addr) => {
                        report.result.latency_ms = (at - start).as_secs_f64() * 1000.0;
                        report.result.resolved_ip = addr.ip().to_string();
                        report.result.reachable = true;
                        return Ok(());
                    }
                    Err(error) => last = error,
                }
            }
            Err(last)
        };
        if let Err(error) = measure.await {
            report.result.error_message = error.to_string();
        }
        Ok(report)
    }
}

#[derive(Debug, Default)]
pub struct ReachabilityProbe {
    pub dns_elapsed: Option<Duration>,
    pub result: ReachabilityProbeResult,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_brackets_only_real_ipv6_literals() {
        assert_eq!(authority("::1", 443), "[::1]:443");
        assert_eq!(authority("[::1]", 443), "[::1]:443");
        assert_eq!(authority("2001:db8::1", 8443), "[2001:db8::1]:8443");
        assert_eq!(authority("[2001:db8::1]", 8443), "[2001:db8::1]:8443");
        assert_eq!(authority("127.0.0.1", 443), "127.0.0.1:443");
        assert_eq!(authority("service.invalid", 443), "service.invalid:443");
        assert_eq!(authority("localhost.", 443), "localhost.:443");
    }

    #[test]
    fn valid_id_matches_task_id_limits() {
        assert!(require_valid_id("health-check-17").is_ok());
        assert!(require_valid_id(&"x".repeat(MAX_ID_LEN)).is_ok());
        for id in ["", " ", "task\n2", "task\t2"] {
            assert!(require_valid_id(id).is_err(), "{id:?}");
        }
        assert!(require_valid_id(&"x".repeat(MAX_ID_LEN + 1)).is_err());
    }

    #[test]
    fn gate_allows_one_probe_then_cools_down() {
        let gate = DiagnosticGate::with_cooldown(Duration::from_millis(30));
        let held = gate.try_acquire().unwrap();
        assert!(matches!(
            gate.try_acquire(),
            Err(CoreError::PolicyDenied(reason)) if reason.contains("active")
        ));
        drop(held);
        assert!(matches!(
            gate.try_acquire(),
            Err(CoreError::PolicyDenied(reason)) if reason.contains("cooldown")
        ));
        std::thread::sleep(Duration::from_millis(40));
        assert!(gate.try_acquire().is_ok());
    }
}
