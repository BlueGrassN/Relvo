//! Control-initiated diagnostic jobs (echo, throughput, reachability).
//!
//! The caller supplies the route snapshot, `TransportRegistry`,
//! `EgressPolicy`, `DnsResolver`, and envelope sink. Dial targets
//! always come from the local snapshot's `ResolvedHop` fields.
//! Fields from the wire request
//! (`via_endpoint`, `server_name`, `pinned_spki_sha256`,
//! `tunnel_credential`) are never used to derive a dial target or a grant,
//! and secrets are never logged.
//!
//! Events: `DiagProgressEvent` STARTED → RUNNING → COMPLETED/FAILED with a
//! per-job monotonic `seq`, emitted through the injected sink in
//! [`ReplyContext`] envelopes (correlation/reply backfilled). Reachability
//! emits `ReachabilityProbeResult` envelopes. There is no cancel message in
//! the frozen proto: dropping the future aborts the job between hops, and
//! every probe self-bounds (≤15 s) plus the shared gate cooldown on drop.
//! Reachability is measured by the dispatching node itself
//! (node -> target from its final egress); there is no external
//! vantage point and no panel-side probing.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::EgressPolicy;
use relvo_core::tunnel_server::diagnostic::ConnectedLeg;
use relvo_core::{CoreError, ResolvedHop, RouteDecision};
use relvo_diag::reachability::{AuthenticatedLeg, DiagnosticScope, ReachabilityProbe};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    DiagProgressEvent, DiagSegmentResult, DiagStage, DiagTaskRequest, DiagThroughputRequest,
    ErrorDetail, ReachabilityProbeRequest, ReachabilityProbeResult,
};
use relvo_transport::{TransportError, registry::TransportRegistry};
use uuid::Uuid;

use super::grant::{endpoint_for, issue_throughput_grant, matching_hop_index};
use super::{DiagSink, DiagState, ReplyContext};

fn denied(message: &str) -> CoreError {
    CoreError::PolicyDenied(message.to_owned())
}

/// Saturating whole-ms clamp for the wire `u32` RTT/DNS fields
/// (0 = unavailable when the probe measured none). A measured
/// sub-ms duration rounds up to 1 so it never reads as unavailable.
fn duration_ms(duration: Option<Duration>) -> u32 {
    duration.map_or(0, |d| {
        let ms = d.as_millis();
        let ms = if ms == 0 && !d.is_zero() { 1 } else { ms };
        u32::try_from(ms).unwrap_or(u32::MAX)
    })
}

/// True when the shared diagnostic gate refused a leg permit
/// (cooldown/active). The throughput loop waits these out — short
/// sleeps and a fresh attempt — instead of bypassing the gate.
fn gate_blocked(error: &CoreError) -> bool {
    matches!(error, CoreError::PolicyDenied(message)
        if message.contains("cooldown") || message.contains("already active"))
}

/// Total payload budget for one throughput job, mirroring the
/// single-grant default payload (`ThroughputGrant::new`, 32 KiB):
/// cumulative delivered bytes across paced chunks never exceed the
/// budget the former one-shot transfer issued.
const THROUGHPUT_TOTAL_BYTES: u32 = 32 * 1024;
/// Sleep between gate-blocked chunk retries (the loop waits the
/// shared gate's cooldown out; it never bypasses it).
const GATE_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Defense in depth after dialing: a session that DID authenticate a peer
/// must authenticate exactly the snapshot hop node (`Some` mismatch denies;
/// `None` sessions come only from dialers whose transport cannot
/// authenticate nodes — production `dialer_for_registry` never yields
/// those because `connect_hop` fails closed at dial time).
fn require_authenticated_hop(leg: &ConnectedLeg, hop: &ResolvedHop) -> Result<(), CoreError> {
    if let Some(actual) = leg.session().peer_node_id()
        && actual != hop.node_id
    {
        return Err(denied("dialled peer does not match the snapshot hop"));
    }
    Ok(())
}

/// Dial one snapshot hop into a node-bound [`ConnectedLeg`]. The production
/// dialer is [`dialer_for_registry`] (`connect_hop`: the transport must
/// authenticate the assigned hop node); tests inject a loopback dialer.
pub type DialLeg = dyn Fn(
        ResolvedHop,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ConnectedLeg, CoreError>> + Send>,
    > + Send
    + Sync;

/// Production dialer: node-bound `ConnectedLeg::connect_hop` against the
/// injected registry, with the endpoint taken from the snapshot hop.
#[must_use]
pub fn dialer_for_registry(registry: TransportRegistry) -> Arc<DialLeg> {
    let registry = Arc::new(registry);
    Arc::new(move |hop: ResolvedHop| {
        let registry = registry.clone();
        Box::pin(async move {
            ConnectedLeg::connect_hop(&registry, &endpoint_for(&hop), hop.node_id)
                .await
                .map_err(CoreError::Transport)
        })
    })
}

/// Executor for control-initiated diag jobs over one node's [`DiagState`].
pub struct DiagJobs {
    state: Arc<DiagState>,
    sink: Arc<DiagSink>,
    dial: Arc<DialLeg>,
}

impl DiagJobs {
    #[must_use]
    pub fn new(state: Arc<DiagState>, sink: Arc<DiagSink>, dial: Arc<DialLeg>) -> Self {
        Self { state, sink, dial }
    }

    /// Executor dialing through `registry` with node binding (`connect_hop`).
    #[must_use]
    pub fn with_registry(
        state: Arc<DiagState>,
        sink: Arc<DiagSink>,
        registry: TransportRegistry,
    ) -> Self {
        Self::new(state, sink, dialer_for_registry(registry))
    }

    /// The shared state (single gate/matrix/metrics) these jobs bind through.
    #[must_use]
    pub fn state(&self) -> &Arc<DiagState> {
        &self.state
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_progress(
        &self,
        ctx: &ReplyContext,
        task_id: &str,
        seq: &mut u32,
        stage_state: DiagStage,
        segments: Vec<DiagSegmentResult>,
        throughput_mbps: f64,
        error: Option<ErrorDetail>,
    ) {
        let event = DiagProgressEvent {
            task_id: task_id.to_owned(),
            seq: *seq,
            completed: matches!(stage_state, DiagStage::Completed | DiagStage::Failed),
            throughput_mbps,
            segments,
            error,
            stage_state: stage_state as i32,
            ..Default::default()
        };
        *seq = seq.saturating_add(1);
        (self.sink)(ctx.envelope(Payload::DiagProgressEvent(event)));
    }

    fn emit_failed(
        &self,
        ctx: &ReplyContext,
        task_id: &str,
        seq: &mut u32,
        segments: Vec<DiagSegmentResult>,
        error: &CoreError,
    ) {
        self.emit_progress(
            ctx,
            task_id,
            seq,
            DiagStage::Failed,
            segments,
            0.0,
            Some(ErrorDetail {
                code: "diag_failed".into(),
                // CoreError display carries no credential material; the
                // request (which holds secrets) is never formatted.
                message: error.to_string(),
                ..Default::default()
            }),
        );
    }

    /// Run echo over every directed leg of `route` starting at `local`,
    /// recording each leg into the matrix probe. `ingress` is the route's
    /// first node id (the node before hop 0). Each leg dials its snapshot
    /// hop with node binding (`ConnectedLeg::connect_hop`), so the
    /// transport-authenticated peer must be the snapshot hop node.
    /// Notify local consumers before the final result can be acted upon.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_echo(
        &self,
        ctx: &ReplyContext,
        req: &DiagTaskRequest,
        route: &RouteDecision,
        ingress: &str,
        local: &str,
        on_measured: impl FnOnce(&[DiagSegmentResult]),
    ) -> Result<Vec<DiagSegmentResult>, CoreError> {
        let mut seq = 0_u32;
        self.emit_progress(
            ctx,
            &req.task_id,
            &mut seq,
            DiagStage::Started,
            Vec::new(),
            0.0,
            None,
        );
        let (segments, error) = self.run_echo_legs(req, route, ingress, local).await;
        match error {
            None => {
                on_measured(&segments);
                self.emit_progress(
                    ctx,
                    &req.task_id,
                    &mut seq,
                    DiagStage::Running,
                    segments.clone(),
                    0.0,
                    None,
                );
                self.emit_progress(
                    ctx,
                    &req.task_id,
                    &mut seq,
                    DiagStage::Completed,
                    segments.clone(),
                    0.0,
                    None,
                );
                Ok(segments)
            }
            Some(error) => {
                // Completed legs ride the FAILED event so the panel sees
                // partial progress alongside the error.
                self.emit_failed(ctx, &req.task_id, &mut seq, segments, &error);
                Err(error)
            }
        }
    }

    /// Run every leg, returning completed segments alongside any error so
    /// partial progress survives into the FAILED progress event.
    async fn run_echo_legs(
        &self,
        req: &DiagTaskRequest,
        route: &RouteDecision,
        ingress: &str,
        local: &str,
    ) -> (Vec<DiagSegmentResult>, Option<CoreError>) {
        let mut segments = Vec::with_capacity(route.hops.len());
        if route.hops.is_empty() {
            return (segments, Some(denied("diagnostic route has no hops")));
        }
        let metrics = match self.state.metrics_for(route.rule_id) {
            Ok(metrics) => metrics,
            Err(error) => return (segments, Some(error)),
        };
        let mut current = local.to_owned();
        for hop in &route.hops {
            let step = async {
                self.state.admit_peer(hop.node_id)?;
                let started = Instant::now();
                let leg = tokio::time::timeout(
                    Duration::from_millis(u64::from(req.timeout_ms)),
                    (self.dial)(hop.clone()),
                )
                .await
                .map_err(|_| TransportError::Timeout)??;
                let established = started.elapsed();
                require_authenticated_hop(&leg, hop)?;
                let scope = DiagnosticScope::bind_with_gate(
                    route,
                    ingress,
                    &current,
                    &hop.node_id.to_string(),
                    AuthenticatedLeg::Outgoing(leg.session()),
                    self.state.gate(),
                    &metrics,
                )?;
                let probe = scope.echo(req).await?;
                let handshake_rtt_ms =
                    duration_ms(probe.handshake_rtt().map(|ack| established + ack));
                let mut segment = probe.segment().clone();
                segment.handshake_rtt_ms = handshake_rtt_ms;
                self.state.record_probe(probe)?;
                Ok::<DiagSegmentResult, CoreError>(segment)
            }
            .await;
            match step {
                Ok(segment) => {
                    segments.push(segment);
                    current = hop.node_id.to_string();
                }
                Err(error) => {
                    // A failed network exchange is an observation. A rejected
                    // identity, unavailable permit or malformed rule is not.
                    if matches!(
                        error,
                        CoreError::Transport(
                            TransportError::Io(_)
                                | TransportError::Closed
                                | TransportError::Timeout
                        ) | CoreError::Io(_)
                    ) {
                        segments.push(DiagSegmentResult {
                            from_node_id: current,
                            to_label: hop.node_id.to_string(),
                            packet_loss_pct: 100.0,
                            error_message: "tunnel connection failed".into(),
                            ..Default::default()
                        });
                    }
                    return (segments, Some(error));
                }
            }
        }
        (segments, None)
    }

    /// Run one throughput leg: issue the grant from the local snapshot
    /// only on exact request match, then upload on the node-bound leg.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_throughput(
        &self,
        ctx: &ReplyContext,
        req: &DiagThroughputRequest,
        route: &RouteDecision,
        ingress: &str,
        local: &str,
    ) -> Result<relvo_diag::throughput::ThroughputProbe, CoreError> {
        let mut seq = 0_u32;
        self.emit_progress(
            ctx,
            &req.task_id,
            &mut seq,
            DiagStage::Started,
            Vec::new(),
            0.0,
            None,
        );
        match self.run_throughput_leg(req, route, ingress, local).await {
            Ok(probe) => {
                let segment = DiagSegmentResult {
                    from_node_id: probe.from_node_id.clone(),
                    to_label: probe.to_node_id.clone(),
                    reachable: true,
                    ..Default::default()
                };
                self.emit_progress(
                    ctx,
                    &req.task_id,
                    &mut seq,
                    DiagStage::Running,
                    vec![segment.clone()],
                    probe.mbps(),
                    None,
                );
                self.emit_progress(
                    ctx,
                    &req.task_id,
                    &mut seq,
                    DiagStage::Completed,
                    vec![segment],
                    probe.mbps(),
                    None,
                );
                Ok(probe)
            }
            Err(error) => {
                self.emit_failed(ctx, &req.task_id, &mut seq, Vec::new(), &error);
                Err(error)
            }
        }
    }

    /// Duration-true throughput leg: the fixed payload budget (see
    /// [`THROUGHPUT_TOTAL_BYTES`]) is split into paced chunks over
    /// `duration_secs`, so the measured rate is sustained over the
    /// requested window instead of a single burst sized by the grant.
    /// Cumulative delivered bytes never exceed the budget; the loop
    /// stops when the budget is exhausted (scheduled at the deadline)
    /// or, after >=1 chunk, when the shared gate stays blocked past
    /// the deadline. Sessions are dialed per chunk (production
    /// sessions claim one stream), under the shared gate throughout.
    async fn run_throughput_leg(
        &self,
        req: &DiagThroughputRequest,
        route: &RouteDecision,
        ingress: &str,
        local: &str,
    ) -> Result<relvo_diag::throughput::ThroughputProbe, CoreError> {
        let hop_index = matching_hop_index(route, req)?;
        let hop = &route.hops[hop_index];
        let peer: Uuid = hop.node_id;
        // Fail closed on snapshot mismatch before any admission/dial;
        // each chunk re-issues (and re-validates) its own grant below.
        let _ = issue_throughput_grant(route, req, ingress, hop_index)?;
        let total_duration = match req.duration_secs {
            1..=15 => Duration::from_secs(u64::from(req.duration_secs)),
            _ => return Err(denied("throughput duration must be in 1..=15")),
        };
        self.state.admit_peer(peer)?;
        let started = Instant::now();
        let deadline = started + total_duration;
        // Chunks are spaced at least the per-principal diagnostic
        // cooldown (production default 5s, `DiagState::admit_peer` on
        // BOTH the dialing and the serving node) apart, and also
        // clear the shared gate's cooldown: a paced chunk inside the
        // serving peer's window is refused before its stream opens.
        // Chunk i is scheduled at started + interval * (i + 1), so
        // the last chunk lands at the deadline; durations under 12s
        // therefore run a single chunk at their deadline.
        let chunks = usize::try_from((req.duration_secs / 6).max(1)).unwrap_or(1);
        let interval = total_duration / u32::try_from(chunks).unwrap_or(1);
        let chunk_bytes = THROUGHPUT_TOTAL_BYTES / u32::try_from(chunks).unwrap_or(1);
        let mut delivered: u32 = 0;
        let mut last: Option<relvo_diag::throughput::ThroughputProbe> = None;
        let mut gate_exhausted = false;
        for index in 0..chunks {
            if gate_exhausted {
                break;
            }
            let slot = started + interval * u32::try_from(index + 1).unwrap_or(1);
            let now = Instant::now();
            if slot > now {
                tokio::time::sleep(slot - now).await;
            }
            let size = if index + 1 == chunks {
                THROUGHPUT_TOTAL_BYTES - chunk_bytes * u32::try_from(index).unwrap_or(0)
            } else {
                chunk_bytes
            };
            loop {
                match self
                    .throughput_chunk(req, route, ingress, local, hop_index, size)
                    .await
                {
                    Ok(probe) => {
                        delivered = delivered.saturating_add(probe.delivered_bytes);
                        last = Some(probe);
                        break;
                    }
                    Err(error) if gate_blocked(&error) && Instant::now() < deadline => {
                        tokio::time::sleep(GATE_RETRY_DELAY).await;
                    }
                    Err(error) if gate_blocked(&error) && delivered > 0 => {
                        gate_exhausted = true;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        let Some(last) = last else {
            return Err(denied("throughput completed no chunk within its budget"));
        };
        Ok(relvo_diag::throughput::ThroughputProbe {
            task_id: req.task_id.clone(),
            rule_id: last.rule_id.clone(),
            from_node_id: last.from_node_id.clone(),
            to_node_id: last.to_node_id.clone(),
            delivered_bytes: delivered,
            elapsed: started.elapsed(),
        })
    }

    /// One paced chunk: fresh grant (exact snapshot match re-checked),
    /// fresh node-bound leg (sessions claim a single stream), bind
    /// through the shared gate, upload on that leg.
    #[allow(clippy::too_many_arguments)]
    async fn throughput_chunk(
        &self,
        req: &DiagThroughputRequest,
        route: &RouteDecision,
        ingress: &str,
        local: &str,
        hop_index: usize,
        bytes: u32,
    ) -> Result<relvo_diag::throughput::ThroughputProbe, CoreError> {
        let hop = &route.hops[hop_index];
        let peer: Uuid = hop.node_id;
        let grant =
            issue_throughput_grant(route, req, ingress, hop_index)?.with_payload_bytes(bytes)?;
        let leg = (self.dial)(hop.clone()).await?;
        require_authenticated_hop(&leg, hop)?;
        let metrics = self.state.metrics_for(route.rule_id)?;
        let scope = DiagnosticScope::bind_with_gate(
            route,
            ingress,
            local,
            &peer.to_string(),
            AuthenticatedLeg::Outgoing(leg.session()),
            self.state.gate(),
            &metrics,
        )?;
        scope.throughput(req, grant, &leg).await
    }

    /// Run a reachability probe on an already-bound final-egress scope
    /// (the caller binds it through the shared gate with the per-rule
    /// metrics; `scope.reachability` itself enforces `final_egress`).
    /// Emits exactly one `ReachabilityProbeResult` envelope; a failed probe
    /// is reported in-band (`reachable: false` + error message), secrets
    /// are never included.
    pub async fn run_reachability(
        &self,
        ctx: &ReplyContext,
        scope: &DiagnosticScope<'_>,
        req: &ReachabilityProbeRequest,
        policy: &EgressPolicy,
        dns: &DnsResolver,
    ) -> Result<ReachabilityProbeResult, CoreError> {
        let result = match scope.reachability(req, policy, dns).await {
            Ok(ReachabilityProbe {
                result,
                dns_elapsed,
            }) => {
                let mut result = result;
                result.dns_ms = duration_ms(dns_elapsed);
                result
            }
            Err(error) => ReachabilityProbeResult {
                probe_id: req.probe_id.clone(),
                reachable: false,
                latency_ms: 0.0,
                resolved_ip: String::new(),
                error_message: error.to_string(),
                ..Default::default()
            },
        };
        (self.sink)(ctx.envelope(Payload::ReachabilityProbeResult(result.clone())));
        Ok(result)
    }
}
