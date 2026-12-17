//! Candidate decisions remain local to a single immutable TCP handler. A
//! selector receives an attempt number and must return the authorized target
//! for that position, including the exact DNS and private-network policy.

use super::dial::timed_out;
use super::{DIAL_TIMEOUT, DialOutcome, TcpModule};
use crate::dns::{normalize_target_host, valid_target_host, validate_candidates};
use crate::{ConnectionContext, CoreError, TargetEndpoint};
use bytes::Bytes;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

/// In-process selector capability. The wire authority is RuleSpec.targets.
pub const DIRECT_TARGETS: &str = "relvo.direct-targets.v1";
pub const MAX_DIRECT_TARGETS: usize = 8;

#[derive(Debug)]
pub struct DirectTargets {
    /// Validated in the engine and checked against every selector decision.
    pub endpoints: Vec<TargetEndpoint>,
    /// Opaque factory input for this rule only, never used as dial authority.
    pub selector_input: Bytes,
}

fn same_target(a: &TargetEndpoint, b: &TargetEndpoint) -> bool {
    a.host == b.host
        && a.port == b.port
        && a.weight == b.weight
        && a.dns_policy == b.dns_policy
        && a.allow_private_lan == b.allow_private_lan
}

impl DirectTargets {
    pub(crate) fn validate(
        &self,
        primary: &TargetEndpoint,
        local: SocketAddr,
        bind_ip: Option<IpAddr>,
    ) -> io::Result<()> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid direct target list");
        if !(2..=MAX_DIRECT_TARGETS).contains(&self.endpoints.len())
            || self.selector_input.is_empty()
            || !same_target(primary, &self.endpoints[0])
        {
            return Err(invalid());
        }
        let mut seen = HashSet::new();
        for target in &self.endpoints {
            if !valid_target_host(&target.host)
                || target.weight != 1
                || matches!(target.port, 0 | 25)
            {
                return Err(invalid());
            }
            let host = if let Ok(ip) = target.host.parse::<IpAddr>() {
                let ip = ip.to_canonical();
                validate_candidates(
                    &[ip],
                    target.port,
                    target.dns_policy,
                    target.allow_private_lan,
                    true,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                if SocketAddr::new(ip, target.port) == local
                    || bind_ip.is_some_and(|source| source.is_ipv4() != ip.is_ipv4())
                {
                    return Err(invalid());
                }
                ip.to_string()
            } else {
                normalize_target_host(&target.host)
            };
            if !seen.insert((host, target.port)) {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

impl TcpModule {
    pub(super) async fn dial_candidates(
        &self,
        pool: &DirectTargets,
        ctx: &mut ConnectionContext,
        source: SocketAddr,
        dial: &mut Option<DialOutcome>,
    ) -> Result<TcpStream, CoreError> {
        let deadline = Instant::now() + DIAL_TIMEOUT;
        let rule = self.config.rule_id;
        let count = pool.endpoints.len();
        if !(2..=MAX_DIRECT_TARGETS).contains(&count) {
            return Err(CoreError::PolicyDenied(
                "invalid candidate count".to_owned(),
            ));
        }
        for (index, expected) in pool.endpoints.iter().enumerate() {
            let now = Instant::now();
            let left = deadline.saturating_duration_since(now);
            if left.is_zero() {
                return Err(timed_out());
            }
            let remaining = u32::try_from(count - index).map_err(|_| timed_out())?;
            let cutoff = now + left / remaining;
            let attempt = u8::try_from(index).map_err(|_| timed_out())?;
            ctx.pro_extensions.insert(
                DIRECT_TARGETS.to_owned(),
                Bytes::copy_from_slice(&[attempt]),
            );
            let route = timeout_at(cutoff, self.selector.select_route(rule, ctx))
                .await
                .map_err(|_| timed_out())??;
            let target = route.target.ok_or(CoreError::RouteNotFound(rule))?;
            let state = dial.insert(DialOutcome {
                endpoint: format!("{}:{}", target.host, target.port),
                rtt_ms: None,
                reporting: None,
            });
            if route.rule_id != rule || !route.hops.is_empty() || !same_target(&target, expected) {
                return Err(CoreError::PolicyDenied(
                    "unauthorized direct selection".to_owned(),
                ));
            }
            let started = Instant::now();
            let upstream = timeout_at(cutoff, self.connect_target(expected, ctx.local_addr))
                .await
                .unwrap_or_else(|_| Err(timed_out()));
            state.rtt_ms = u32::try_from(started.elapsed().as_millis()).ok();
            match upstream {
                Ok(stream) => {
                    return timeout_at(deadline, self.write_proxy(stream, source))
                        .await
                        .map_err(|_| timed_out())?;
                }
                Err(CoreError::Io(error)) if remaining > 1 => {
                    tracing::debug!(%rule, index, %error, "direct connection attempt failed");
                    let selector = self.selector.clone();
                    let endpoint = state.endpoint.clone();
                    let rtt_ms = state.rtt_ms;
                    // Keep the same future outside the cancellable handler. A
                    // cutoff during an async callback must not invoke it twice.
                    let report = state.reporting.insert(Box::pin(async move {
                        selector
                            .report_outcome(rule, &endpoint, false, rtt_ms)
                            .await;
                    }));
                    let result = timeout_at(deadline, report).await;
                    *dial = None;
                    if result.is_err() {
                        tracing::warn!(%rule, index, "direct failure report exceeded dial deadline");
                        return Err(timed_out());
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(CoreError::RouteNotFound(rule))
    }
}
