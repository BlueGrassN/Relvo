use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use relvo_core::metrics::RuleMetrics;
use relvo_core::tunnel_server::TunnelPolicy;
use relvo_core::tunnel_server::diagnostic::AcceptedDiag;
use relvo_core::{CoreError, RouteDecision, TransportError};
use relvo_proto::v1::{DiagSegmentResult, DiagTaskRequest};
use relvo_transport::AsyncStream;
use relvo_transport::frame::{FrameCmd, write_header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use crate::reachability::{
    AuthenticatedLeg, DiagnosticGate, DiagnosticScope, denied, probe_timeout, require,
};

const MAX_COUNT: u8 = 8;
const READY: u8 = 0xa1;
const TOTAL: Duration = Duration::from_secs(15);

async fn send(io: &mut dyn AsyncStream, metrics: &RuleMetrics, value: u8) -> Result<(), CoreError> {
    io.write_u8(value).await?;
    metrics.diag_bytes.add(1);
    Ok(io.flush().await?)
}

async fn receive(io: &mut dyn AsyncStream, metrics: &RuleMetrics) -> Result<u8, CoreError> {
    let value = io.read_u8().await?;
    metrics.diag_bytes.add(1);
    Ok(value)
}

pub(crate) async fn within<T>(
    deadline: Instant,
    operation: impl Future<Output = T>,
) -> Result<(T, Instant), TransportError> {
    let mut operation = std::pin::pin!(operation);
    let guarded = poll_fn(|cx| {
        if Instant::now() >= deadline {
            return std::task::Poll::Ready(Err(TransportError::Timeout));
        }
        operation.as_mut().poll(cx).map(|value| {
            let at = Instant::now();
            (at < deadline)
                .then_some((value, at))
                .ok_or(TransportError::Timeout)
        })
    });
    timeout_at(deadline, guarded)
        .await
        .map_err(|_| TransportError::Timeout)?
}

#[cfg(test)]
#[tokio::test]
async fn expired_deadline_rejects_even_a_ready_operation() {
    assert!(within(Instant::now(), async {}).await.is_err());
}

impl DiagnosticScope<'_> {
    /// Serve Echo on an [`AcceptedDiag`] delivered by the dispatcher, mirroring
    /// `serve_throughput`: the physical peer and RV header come from the
    /// accepted leg itself, admission is taken before any I/O, and
    /// `verified_peer` (a trusted lookup of the node authenticated on this
    /// connection, e.g. the transport-verified peer identity or an enrollment
    /// proof for this socket pair) must return this segment's `from_node_id`
    /// before payload is read. Neither a socket address nor any RV header
    /// field proves identity.
    pub async fn serve_echo_accepted(
        &self,
        mut leg: AcceptedDiag<'_>,
        verified_peer: impl FnOnce(&mut AcceptedDiag<'_>) -> Result<String, CoreError>,
    ) -> Result<(), CoreError> {
        self.authorize_frame(leg.peer(), leg.header(), FrameCmd::DiagEcho)?;
        let _permit = self.acquire()?;
        let (id, _) = within(Instant::now() + TOTAL, async { verified_peer(&mut leg) }).await?;
        require(id? == self.segment.from_node_id)?;
        self.serve_echo_io(leg.stream()).await
    }

    async fn serve_echo_io(&self, io: &mut dyn AsyncStream) -> Result<(), CoreError> {
        within(Instant::now() + TOTAL, async {
            let count = receive(io, self.metrics).await?;
            require((1..=MAX_COUNT).contains(&count))?;
            send(io, self.metrics, READY).await?;
            for seq in 1..=count {
                require(receive(io, self.metrics).await? == seq)?;
                send(io, self.metrics, seq).await?;
            }
            Ok(())
        })
        .await?
        .0
    }

    /// Measure the RV setup acknowledgment and each Echo on this established adjacent session.
    /// On the first failed exchange, stop using the stream and return one segment result.
    pub async fn echo(&self, req: &DiagTaskRequest) -> Result<TcpingProbe, CoreError> {
        let header = self.header(FrameCmd::DiagEcho)?;
        self.check_target(&req.target_host, req.target_port)?;
        let budget = probe_timeout(req.timeout_ms)?;
        let count = u8::try_from(req.probe_count).map_err(|_| denied())?;
        require(req.include_hops && req.rule_id.parse().ok() == Some(header.rule_id))?;
        require((1..=MAX_COUNT).contains(&count))?;
        let session = self.outgoing()?;
        let _permit = self.acquire()?;
        let start = Instant::now();
        let deadline = start + budget;
        let mut io = within(deadline, session.open_stream()).await?.0?;
        let setup = async {
            write_header(&mut io, &header)
                .await
                .map_err(std::io::Error::other)?;
            send(io.as_mut(), self.metrics, count).await
        };
        within(deadline, setup).await?.0?;
        let mut handshake = None;
        let (mut sum, mut replies, mut attempted) = (Duration::ZERO, 0_u8, 0_u8);
        let measure = async {
            let (ack, ready) = within(deadline, receive(io.as_mut(), self.metrics)).await?;
            require(ack? == READY)?;
            handshake = Some(ready - start);
            for seq in 1..=count {
                let sent = Instant::now();
                let echo = async {
                    io.write_u8(seq).await?;
                    attempted = seq;
                    self.metrics.diag_bytes.add(1);
                    io.flush().await?;
                    require(receive(io.as_mut(), self.metrics).await? == seq)
                };
                let (reply, received) = within((start + TOTAL).min(sent + budget), echo).await?;
                reply?;
                sum += received - sent;
                replies += 1;
            }
            Ok::<_, CoreError>(())
        }
        .await;
        Ok(TcpingProbe {
            segment: DiagSegmentResult {
                reachable: replies != 0,
                latency_ms: sum.as_secs_f64() * 1000.0 / f64::from(replies.max(1)),
                packet_loss_pct: 100.0 * (1.0 - f64::from(replies) / f64::from(attempted.max(1))),
                error_message: match measure {
                    Err(e) if attempted == 0 && handshake.is_some() => return Err(e),
                    r => r.err().map(|e| e.to_string()).unwrap_or_default(),
                },
                ..self.segment.clone()
            },
            handshake,
            rule: header.rule_id.to_string(),
            at: Instant::now(),
        })
    }
}
/// Production [`TunnelPolicy`] for final-hop Echo on this node.
///
/// The dispatcher delivers each `DiagEcho` request as an [`AcceptedDiag`];
/// this policy binds a [`DiagnosticScope`] through the node's shared
/// [`DiagnosticGate`] and serves it via
/// [`DiagnosticScope::serve_echo_accepted`]. Peer identity is proven only
/// from the accepted leg's transport-authenticated `peer_node_id` (used
/// both as the scope's verified peer and re-proven by the `verified_peer`
/// closure); a socket address or frame field never authenticates. The
/// `resolve` callback is the integrator's trusted, local lookup from the
/// accepted leg to the segment's `(route, ingress node, local node)`; it
/// must come from enrolled control-plane state, never from frame contents.
type DiagResolve =
    dyn Fn(&AcceptedDiag<'_>) -> Result<(RouteDecision, String, String), CoreError> + Send + Sync;

/// Per-rule metrics lookup keyed by the resolved route's `rule_id`, so
/// served echo bytes are attributed to the rule they were served for.
type DiagMetricsResolve = dyn Fn(Uuid) -> Result<Arc<RuleMetrics>, CoreError> + Send + Sync;

pub struct DiagEchoPolicy {
    gate: Arc<DiagnosticGate>,
    metrics_for: Arc<DiagMetricsResolve>,
    resolve: Arc<DiagResolve>,
}

impl DiagEchoPolicy {
    /// Policy counting all served echo bytes into one shared metrics arc.
    #[must_use]
    pub fn new(
        gate: Arc<DiagnosticGate>,
        metrics: Arc<RuleMetrics>,
        resolve: impl Fn(&AcceptedDiag<'_>) -> Result<(RouteDecision, String, String), CoreError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self::with_metrics_resolver(gate, move |_| Ok(metrics.clone()), resolve)
    }

    /// Policy resolving the metrics arc per served leg from the resolved
    /// route's `rule_id` (integrator's per-rule registry).
    #[must_use]
    pub fn with_metrics_resolver(
        gate: Arc<DiagnosticGate>,
        metrics_for: impl Fn(Uuid) -> Result<Arc<RuleMetrics>, CoreError> + Send + Sync + 'static,
        resolve: impl Fn(&AcceptedDiag<'_>) -> Result<(RouteDecision, String, String), CoreError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            gate,
            metrics_for: Arc::new(metrics_for),
            resolve: Arc::new(resolve),
        }
    }
}

impl TunnelPolicy for DiagEchoPolicy {
    fn diagnostic<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let authenticated = || {
                CoreError::Transport(TransportError::Auth(
                    "diagnostic peer is not authenticated".into(),
                ))
            };
            let peer_node_id = diag.peer_node_id().ok_or_else(authenticated)?;
            let (route, ingress, local) = (self.resolve)(&diag)?;
            let metrics = (self.metrics_for)(route.rule_id)?;
            let scope = DiagnosticScope::bind_with_gate(
                &route,
                &ingress,
                &local,
                &peer_node_id.to_string(),
                AuthenticatedLeg::Incoming(diag.peer()),
                &self.gate,
                &metrics,
            )?;
            scope
                .serve_echo_accepted(diag, |leg| {
                    leg.peer_node_id()
                        .map(|id| id.to_string())
                        .ok_or_else(authenticated)
                })
                .await
        })
    }
}

/// One completed leg observation. The segment's latency is the mean of verified replies.
#[derive(Debug)]
pub struct TcpingProbe {
    pub(crate) segment: DiagSegmentResult,
    pub(crate) rule: String,
    pub(crate) at: Instant,
    pub(crate) handshake: Option<Duration>,
}

impl TcpingProbe {
    #[must_use]
    pub fn handshake_rtt(&self) -> Option<Duration> {
        self.handshake
    }

    #[must_use]
    pub fn segment(&self) -> &DiagSegmentResult {
        &self.segment
    }
}
