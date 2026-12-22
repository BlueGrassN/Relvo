//! Envelope construction, outbound queue, and handler seams.
//! Extracted from `conn.rs` for the per-file line cap.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use relvo_proto::v1::ControlEnvelope;
use relvo_proto::v1::control_envelope::Payload;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::ConnError;

/// Build a fresh outbound envelope (new `msg_id`, current time,
/// correlation/reply passthrough). Uncorrelated sends pass "".
#[must_use]
pub fn make_envelope(
    payload: Payload,
    correlation_id: &str,
    reply_to: &str,
    now_unix: i64,
) -> ControlEnvelope {
    ControlEnvelope {
        msg_id: Uuid::new_v4().to_string(),
        sent_at_unix: now_unix,
        correlation_id: correlation_id.to_string(),
        reply_to: reply_to.to_string(),
        payload: Some(payload),
        ..Default::default()
    }
}

/// Build a reply envelope: `correlation_id` is the request's (or
/// its `msg_id` when it carried none) and `reply_to` is the
/// request's `msg_id` (protocol §3; mirrors diag `ReplyContext`).
#[must_use]
pub fn reply_envelope(
    request: &ControlEnvelope,
    payload: Payload,
    now_unix: i64,
) -> ControlEnvelope {
    let correlation_id = if request.correlation_id.is_empty() {
        request.msg_id.clone()
    } else {
        request.correlation_id.clone()
    };
    make_envelope(payload, &correlation_id, &request.msg_id, now_unix)
}

/// Static payload-class name for logs (never logs payload data).
#[must_use]
pub fn payload_kind(payload: &Payload) -> &'static str {
    match payload {
        Payload::Challenge(_) => "challenge",
        Payload::AuthResponse(_) => "auth_response",
        Payload::AuthResult(_) => "auth_result",
        Payload::ResumeCheck(_) => "resume_check",
        Payload::UpToDate(_) => "up_to_date",
        Payload::SignedDeltaBatch(_) => "signed_delta_batch",
        Payload::FullSnapshot(_) => "full_snapshot",
        Payload::CrlUpdate(_) => "crl_update",
        Payload::EndpointsUpdate(_) => "endpoints_update",
        Payload::QuotaBudgetHint(_) => "quota_budget_hint",
        Payload::Heartbeat(_) => "heartbeat",
        Payload::RouteStatusReport(_) => "route_status_report",
        Payload::TrafficBatchReport(_) => "traffic_batch_report",
        Payload::TrafficPageFrame(_) => "traffic_page_frame",
        Payload::TrafficBatchAck(_) => "traffic_batch_ack",
        Payload::NodeMetrics(_) => "node_metrics",
        Payload::DiagTaskRequest(_) => "diag_task_request",
        Payload::DiagThroughputCommand(_) => "diag_throughput_command",
        Payload::DiagThroughputReady(_) => "diag_throughput_ready",
        Payload::DiagProgressEvent(_) => "diag_progress_event",
        Payload::ReachabilityProbeRequest(_) => "reachability_probe_request",
        Payload::ReachabilityProbeResult(_) => "reachability_probe_result",
        Payload::RingLogSnapshot(_) => "ring_log_snapshot",
        Payload::UpgradeTask(_) => "upgrade_task",
        Payload::UpgradeStatusReport(_) => "upgrade_status_report",
        Payload::CaRotation(_) => "ca_rotation",
        Payload::CertRenewRequest(_) => "cert_renew_request",
        Payload::CertRenewResponse(_) => "cert_renew_response",
        Payload::ErrorDetail(_) => "error_detail",
        Payload::RingLogRequest(_) => "ring_log_request",
    }
}

fn is_droppable(payload: &Payload) -> bool {
    // Telemetry classes may be dropped under queue pressure
    // (next report supersedes); request/response classes (diag,
    // cert renew, upgrade status) must surface QueueFull instead.
    matches!(
        payload,
        Payload::NodeMetrics(_) | Payload::Heartbeat(_) | Payload::TrafficBatchAck(_)
    )
}

/// Cloneable outbound handle into the running loop (bounded queue).
#[derive(Clone)]
pub struct ControlSender {
    pub(super) tx: mpsc::Sender<ControlEnvelope>,
}

impl fmt::Debug for ControlSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlSender")
            .field("capacity", &self.tx.capacity())
            .finish()
    }
}

impl ControlSender {
    /// Queue one envelope without blocking.
    ///
    /// Returns `Ok(true)` when queued, `Ok(false)` when a droppable
    /// telemetry/status envelope was shed because the queue is
    /// full, and `Err(QueueFull)` for non-droppable classes.
    pub fn try_send(&self, envelope: ControlEnvelope) -> Result<bool, ConnError> {
        let kind = envelope.payload.as_ref().map_or("none", payload_kind);
        let droppable = envelope.payload.as_ref().is_some_and(is_droppable);
        match self.tx.try_send(envelope) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_env)) => {
                if droppable {
                    tracing::debug!(
                        kind,
                        "control outbound queue full; shedding telemetry envelope"
                    );
                    Ok(false)
                } else {
                    Err(ConnError::QueueFull)
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(ConnError::Transport),
        }
    }
}

/// Adapt a [`ControlSender`] to the diag jobs' synchronous sink
/// (`Arc<dyn Fn(ControlEnvelope) + Send + Sync>`). Droppable diag
/// progress shedding is reported via tracing (kind only); the sink
/// signature cannot return errors.
#[must_use]
pub fn diag_sink(sender: ControlSender) -> Arc<dyn Fn(ControlEnvelope) + Send + Sync> {
    Arc::new(move |envelope: ControlEnvelope| {
        if let Err(error) = sender.try_send(envelope) {
            tracing::warn!(error = %error, "diag sink dropped envelope: control queue unavailable");
        }
    })
}

/// Inbound handler implemented by the runtime/diag layers.
pub trait ControlHandler: Send + Sync {
    /// Any envelope not consumed by the loop's own framing.
    fn on_envelope<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    /// A validated resume reply or a snapshot to reconcile. The ticket is
    /// local to the connection loop and never comes from the peer. A busy
    /// production bridge must fail the session rather than lose the request.
    fn on_sync<'a>(
        &'a self,
        envelope: ControlEnvelope,
        _ticket: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            self.on_envelope(envelope).await;
            true
        })
    }
    /// Link-state transition (`true` after WS connect, before auth).
    fn on_connection_state<'a>(
        &'a self,
        connected: bool,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    /// A verified `EndpointsUpdate` was applied (hot-swap point;
    /// the runtime persists the new endpoints/pins here).
    #[allow(unused_variables)]
    fn on_endpoints_updated<'a>(
        &'a self,
        endpoints: &[String],
        pins_hex: &[String],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

/// Handler that discards everything (pre-runtime bring-up/tests).
#[derive(Debug, Default)]
pub struct NoopControlHandler;

impl ControlHandler for NoopControlHandler {
    fn on_envelope<'a>(
        &'a self,
        _envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }

    fn on_connection_state<'a>(
        &'a self,
        _connected: bool,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

/// Handler adapting a synchronous envelope sink (diag `DiagSink`
/// shape) — envelopes only; link-state is a no-op here.
pub struct FnControlHandler {
    sink: Arc<dyn Fn(ControlEnvelope) + Send + Sync>,
}

impl FnControlHandler {
    #[must_use]
    pub fn new(sink: Arc<dyn Fn(ControlEnvelope) + Send + Sync>) -> Self {
        Self { sink }
    }
}

impl ControlHandler for FnControlHandler {
    fn on_envelope<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            (self.sink)(envelope);
        })
    }

    fn on_connection_state<'a>(
        &'a self,
        _connected: bool,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}
