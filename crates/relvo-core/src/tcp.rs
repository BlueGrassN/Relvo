//! TCP ingress for a rule selected by the listener or port dispatcher.

#[cfg(target_os = "linux")]
mod backpressure;
mod dial;
mod inspection;
mod selection;
pub use selection::{DIRECT_TARGETS, DirectTargets, MAX_DIRECT_TARGETS};
pub mod pacing;
mod relay;
mod udp_tunnel;

use pacing::RateBuckets;

use crate::metrics::RuleMetrics;
use crate::{
    ConnectionContext, CoreError, RouteMatcher, TargetSelector, TrafficInterceptor,
    dns::DnsResolver,
    peek::{PeekDecision, PeekPolicy, inspect_first_non_empty_client_chunk, peek_pre_dial_tls},
    sockopt::SocketOptions,
};
use bytes::Bytes;
use ipnet::IpNet;
use relvo_proto::v1::Protocol;
use relvo_sys_io::PipePool;
use relvo_transport::proxy_proto::{ProxyProtoMode, read_inbound_proxy_proto};
use relvo_transport::registry::TransportRegistry;
use std::sync::Arc;
use std::{collections::HashMap, io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const CANCEL_REPORT_TIMEOUT: Duration = Duration::from_secs(1);
/// Live gauge ownership follows the connection future, including an abort
/// or unwind between admission, dialing and the end of the relay.
struct ConnectionGauge<'a>(&'a RuleMetrics);

impl<'a> ConnectionGauge<'a> {
    fn track(metrics: &'a RuleMetrics) -> Self {
        metrics.total_conns.add(1);
        metrics.active_conns.add(1);
        Self(metrics)
    }
}

impl Drop for ConnectionGauge<'_> {
    fn drop(&mut self) {
        self.0.active_conns.sub(1);
    }
}

struct DialOutcome {
    endpoint: String,
    rtt_ms: Option<u32>,
    // A cancelled retry must finish the in-progress report, never repeat it.
    reporting: Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>>,
}

#[derive(Debug, Default)]
pub struct TcpConfig {
    pub rule_id: Uuid,
    pub proxy_mode: ProxyProtoMode,
    /// Send v1 or v2 before any upstream payload. An authenticated tunnel
    /// transports only the verified client address to an opted-in egress.
    pub outbound_proxy_mode: ProxyProtoMode,
    pub trusted_proxies: Vec<IpNet>,
    pub peek: PeekPolicy,
    /// Parse `ClientHello` before route selection so the selector can use its SNI.
    pub peek_for_sni: bool,
    /// Require a complete TLS `ClientHello` and a matching DNS name before any dial.
    pub sni_policy: Option<Arc<crate::peek::SniPolicy>>,
    /// Deadline for the first client chunk in the late-peek paths
    /// (`late_peek` and the `relay_buffered` late arm). `Duration::ZERO`
    /// selects the 3s header-peek default (`HEADER_TIMEOUT`); see
    /// `peek_timeout`. This bound always applies, including when no idle
    /// timeout is configured, so a silent client cannot hold the guard
    /// permit and upstream FD forever.
    pub peek_first_chunk_timeout: Duration,
    pub direct_options: SocketOptions,
    /// Immutable candidate authority for an installed direct selector.
    pub direct_targets: Option<Arc<DirectTargets>>,
    pub idle_timeout: Option<Duration>,
    /// Client -> target rate in bytes/second; `0` means unlimited. Materialized
    /// into shared buckets by `engine::rates` for rule-driven modules.
    pub rate_up_bytes_per_sec: u64,
    /// Target -> client rate in bytes/second; `0` means unlimited.
    pub rate_down_bytes_per_sec: u64,
    /// Burst capacity for buckets built from the bps fields; `0` selects the
    /// bucket default. Ignored when `rate_buckets` is preset.
    pub rate_burst_bytes: usize,
    /// Shared per-direction buckets for direct relay pacing. When preset this
    /// wins over the bps fields; when absent but a bps field is set, the relay
    /// falls back to a bucket pair scoped to that single connection.
    pub rate_buckets: Option<Arc<RateBuckets>>,
    /// Per-rule traffic counters updated by `handle`; `None` disables metrics.
    pub metrics: Option<Arc<RuleMetrics>>,
}

impl TcpConfig {
    /// Effective first-chunk peek deadline: an unset (`ZERO`) field uses
    /// the 3s header-peek default.
    pub(crate) fn peek_timeout(&self) -> Duration {
        if self.peek_first_chunk_timeout.is_zero() {
            HEADER_TIMEOUT
        } else {
            self.peek_first_chunk_timeout
        }
    }

    pub(crate) fn rate_buckets(&self) -> Option<Arc<RateBuckets>> {
        if let Some(buckets) = &self.rate_buckets {
            return Some(buckets.clone());
        }
        // The engine materializes shared buckets from the bps fields; a bare
        // `TcpModule` with only bps set gets a per-connection pair instead.
        (self.rate_up_bytes_per_sec != 0 || self.rate_down_bytes_per_sec != 0).then(|| {
            Arc::new(RateBuckets::new(
                self.rate_up_bytes_per_sec,
                self.rate_down_bytes_per_sec,
                self.rate_burst_bytes,
            ))
        })
    }
}

pub struct TcpModule {
    pub config: TcpConfig,
    pub interceptor: Arc<dyn TrafficInterceptor>,
    pub selector: Arc<dyn TargetSelector>,
    pub dns: Arc<DnsResolver>,
    pub transports: Arc<TransportRegistry>,
    pub pipes: Arc<PipePool>,
    /// Optional route matcher. Consulted in `handle` after the pre-dial peek has
    /// populated `ConnectionContext::sni`, before the static route is
    /// selected: `None` (default) leaves routing unchanged; `Some`
    /// returning the current rule (or no rule) confirms the static
    /// decision. A different rule cannot override the dispatcher's
    /// selected guard, rate limits and metrics, so reject that connection.
    pub matcher: Option<Arc<dyn RouteMatcher>>,
}

fn log_completion(result: Result<Result<(), CoreError>, JoinError>) {
    match result {
        Ok(Err(error)) => tracing::debug!(%error, "TCP connection closed"),
        Err(error) if error.is_panic() => tracing::warn!("TCP connection task panicked"),
        _ => {}
    }
}

impl TcpModule {
    /// Serves a bound listener, isolating each connection in its own task.
    pub async fn run(
        self: Arc<Self>,
        listener: TcpListener,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                Some(result) = tasks.join_next() => log_completion(result),
                accepted = listener.accept() => match accepted {
                    Ok((client, _)) => {
                        let ingress = self.clone();
                        let session = cancel.clone();
                        tasks.spawn(async move { ingress.forward(client, &session).await });
                    }
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => {},
                    #[cfg(target_os = "linux")]
                    Err(error) if matches!(
                        error.raw_os_error().map(nix::errno::Errno::from_raw),
                        Some(nix::errno::Errno::EMFILE | nix::errno::Errno::ENFILE)
                    ) => {
                        let _ = timeout(Duration::from_millis(100), cancel.cancelled()).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        drop(listener);
        // Each forwarding task observes this same cancellation token.
        // Allow selected routes to report their outcome before returning.
        while let Some(result) = tasks.join_next().await {
            log_completion(result);
        }
        Ok(())
    }

    /// For dispatchers that supervise their own connection tasks.
    pub async fn forward(
        &self,
        client: TcpStream,
        cancel: &CancellationToken,
    ) -> Result<(), CoreError> {
        self.forward_prefetched(client, cancel, None).await
    }

    pub(crate) async fn forward_prefetched(
        &self,
        client: TcpStream,
        cancel: &CancellationToken,
        hello: Option<(Bytes, String)>,
    ) -> Result<(), CoreError> {
        let mut dial = None;
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            result = self.handle(client, &mut dial, hello) => Some(result),
        };
        if let Some(mut dial) = dial {
            if let Some(report) = dial.reporting.take() {
                if timeout(CANCEL_REPORT_TIMEOUT, report).await.is_err() {
                    tracing::warn!(rule_id = %self.config.rule_id, "TCP retry report timed out during cancellation");
                }
                return outcome.unwrap_or(Ok(()));
            }
            let ok = outcome.as_ref().is_some_and(Result::is_ok);
            // Cancellation must release the connection gauge and sockets
            // immediately, while still notifying the selected endpoint once.
            let mut report =
                self.selector
                    .report_outcome(self.config.rule_id, &dial.endpoint, ok, dial.rtt_ms);
            tokio::select! {
                biased;
                () = &mut report => {}
                () = cancel.cancelled() => {
                    if timeout(CANCEL_REPORT_TIMEOUT, report).await.is_err() {
                        tracing::warn!(rule_id = %self.config.rule_id, "TCP outcome callback timed out during cancellation");
                    }
                }
            }
        }
        outcome.unwrap_or(Ok(()))
    }

    fn check_route_matcher(&self, ctx: &ConnectionContext, rule: Uuid) -> Result<(), CoreError> {
        // Route-matcher injection point: with an SNI-known context,
        // a matcher may confirm the static rule or decline (None);
        // selecting a different rule here would bypass that rule's guard.
        if let Some(matcher) = &self.matcher
            && let Some(matched) = matcher.match_route(ctx)
            && matched != rule
        {
            tracing::warn!(
                %rule,
                %matched,
                sni = ?ctx.sni,
                "route matcher selected a different rule than the bound handler; dropping connection"
            );
            return Err(CoreError::PolicyDenied(
                "route matcher selected a different rule".to_owned(),
            ));
        }
        Ok(())
    }

    async fn inspect_prefix(
        &self,
        client: &mut TcpStream,
        ctx: &mut ConnectionContext,
        mut prefix: Bytes,
        hello: Option<(Bytes, String)>,
    ) -> Result<Bytes, CoreError> {
        let cfg = &self.config;
        if let Some((bytes, name)) = hello {
            // Only the exact-SNI dispatcher can supply a prefetched ClientHello.
            // The selected handler still enforces its own policy before dialing.
            if cfg.proxy_mode != ProxyProtoMode::Off || cfg.sni_policy.is_none() {
                return Err(CoreError::PolicyDenied("invalid shared SNI handler".into()));
            }
            prefix = bytes;
            ctx.sni = Some(name);
        } else if cfg.peek.require_tls || cfg.peek_for_sni || cfg.sni_policy.is_some() {
            (prefix, ctx.sni) = inspect(
                &mut *client,
                prefix,
                &cfg.peek,
                true,
                cfg.sni_policy.is_some() || cfg.peek.reject_empty_sni,
                cfg.peek_timeout(),
            )
            .await?;
        }
        if let Some(policy) = &cfg.sni_policy
            && !ctx.sni.as_deref().is_some_and(|name| policy.permits(name))
        {
            return Err(CoreError::PolicyDenied("TLS SNI mismatch".to_owned()));
        }
        if let Some(inspector) = self.interceptor.inspector() {
            prefix =
                inspection::preflight(inspector, ctx, &mut *client, prefix, cfg.peek_timeout())
                    .await?;
        }
        Ok(prefix)
    }

    async fn handle(
        &self,
        mut client: TcpStream,
        dial: &mut Option<DialOutcome>,
        hello: Option<(Bytes, String)>,
    ) -> Result<(), CoreError> {
        let cfg = &self.config;
        let rule = cfg.rule_id;
        client.set_nodelay(true)?;
        let peer = client.peer_addr()?;
        let (mode, trusted) = (cfg.proxy_mode, &cfg.trusted_proxies);
        let proxy = read_inbound_proxy_proto(&mut client, peer, mode, trusted, HEADER_TIMEOUT)
            .await
            .map_err(|error| CoreError::PolicyDenied(error.to_string()))?;
        let mut ctx = ConnectionContext {
            peer_addr: peer,
            local_addr: if let Some(adapter) = self.interceptor.listener() {
                adapter.local_tcp(&client)?
            } else {
                client.local_addr()?
            },
            rule_id: Some(rule),
            client_addr: proxy.client_addr.unwrap_or(peer).ip().to_canonical(),
            protocol: Protocol::Tcp,
            sni: None,
            pro_extensions: HashMap::new(),
        };
        // Admission uses the authenticated source for the selected rule.
        let permit = self.interceptor.check_and_acquire(&ctx, None).await?;
        let termination = permit.termination();
        let run = async {
            let source_addr = proxy.client_addr.unwrap_or(peer);
            let prefix = self
                .inspect_prefix(&mut client, &mut ctx, proxy.leftover, hello)
                .await?;
            self.check_route_matcher(&ctx, rule)?;
            if let Some(pool) = &cfg.direct_targets {
                let _gauge = cfg.metrics.as_deref().map(ConnectionGauge::track);
                let upstream = self
                    .dial_candidates(pool, &mut ctx, source_addr, dial)
                    .await?;
                self.relay_direct(client, upstream, prefix).await?;
                return Ok(());
            }
            let mut route = self.selector.select_route(rule, &ctx).await?;
            if let Some(adapter) = self.interceptor.listener() {
                if !route.hops.is_empty() || route.rule_id != rule {
                    return Err(CoreError::RouteNotFound(rule));
                }
                if let Some(target) = route.target.as_mut() {
                    target.port = adapter.target_port(ctx.local_addr, target.port)?;
                }
            }
            let Some(target) = route.target.as_ref().filter(|_| route.rule_id == rule) else {
                return Err(CoreError::RouteNotFound(rule));
            };
            let _gauge = cfg.metrics.as_deref().map(ConnectionGauge::track);
            let dial = dial.insert(DialOutcome {
                endpoint: format!("{}:{}", target.host, target.port),
                rtt_ms: None,
                reporting: None,
            });
            let dial_started = Instant::now();
            if route.hops.is_empty() {
                let upstream = self.dial_direct(target, source_addr, ctx.local_addr).await;
                dial.rtt_ms = u32::try_from(dial_started.elapsed().as_millis()).ok();
                self.relay_direct(client, upstream?, prefix).await?;
            } else {
                let upstream = self.dial_tunnel(&route, target, source_addr).await;
                dial.rtt_ms = u32::try_from(dial_started.elapsed().as_millis()).ok();
                let (stream, _session) = upstream?;
                self.relay_buffered(client.split(), tokio::io::split(stream), prefix)
                    .await?;
            }
            Ok(())
        };
        if let Some(signal) = termination {
            tokio::select! {
                biased;
                () = signal.cancelled() => Err(CoreError::PolicyDenied("flow authorization ended".into())),
                result = run => result,
            }
        } else {
            run.await
        }
    }
}

async fn inspect(
    reader: impl AsyncRead + Unpin,
    prefix: Bytes,
    policy: &PeekPolicy,
    pre_dial: bool,
    require_complete_sni: bool,
    first_chunk_timeout: Duration,
) -> Result<(Bytes, Option<String>), CoreError> {
    let reader = io::Cursor::new(prefix).chain(reader);
    let (decision, stream) = if require_complete_sni {
        crate::peek::peek_complete_sni(reader, first_chunk_timeout).await?
    } else if pre_dial {
        peek_pre_dial_tls(reader, policy, true, first_chunk_timeout).await?
    } else {
        // Late peek owns no `inspect_stream` timeout of its own (the
        // greeting direction runs alongside), so bound the wait here.
        // Expiry is a hard `TimedOut` error — not the optional-peek
        // `Allow` downgrade `inspect_stream` applies to its own
        // deadlines — because a client that never sends its first chunk
        // must release its permit and upstream instead of proceeding
        // uninspected. EOF and cap classification inside `peek` are
        // unchanged: they resolve before this deadline when they apply.
        match timeout(
            first_chunk_timeout,
            inspect_first_non_empty_client_chunk(reader, policy),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => return Err(CoreError::Io(io::ErrorKind::TimedOut.into())),
        }
    };
    let PeekDecision::Allow { sni } = decision else {
        return Err(CoreError::PolicyDenied(format!("TCP peek: {decision:?}")));
    };
    let (inspected, reader) = stream.into_parts();
    let (previous, _) = reader.into_inner();
    // If there are unread Proxy Protocol leftovers, all inspected bytes came from that prefix.
    if previous.position() < previous.get_ref().len() as u64 {
        return Ok((previous.into_inner(), sni));
    }
    Ok((inspected, sni))
}
