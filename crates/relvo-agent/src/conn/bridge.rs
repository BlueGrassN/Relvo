//! Production `conn` → supervisor bridge (`P0-1`).
//!
//! [`BridgeHandler`] implements [`ControlHandler`] by forwarding every
//! envelope, link-state transition, and verified endpoints rotation
//! into a bounded `mpsc` consumed by the single supervisor task that
//! owns `AgentRuntime`. Forwarding is `try_send` only: the connection
//! loop never blocks on a busy supervisor (snapshot applies are the
//! slow path), and a full queue drops the event with a loud warning —
//! never a silent loss and never a stalled control loop.
//!
//! This file is declared as a module from `supervisor.rs` via a
//! `#[path]` attribute because `conn.rs` is outside this slice's
//! write allowlist; all paths here are absolute `crate::` paths so the
//! declaration site does not matter.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use relvo_proto::v1::ControlEnvelope;
use relvo_proto::v1::control_envelope::Payload;
use tokio::sync::mpsc;

use crate::conn::{ControlHandler, payload_kind};

/// Default bridge queue capacity (bounded; drops are warned).
pub const BRIDGE_CAPACITY: usize = 256;

/// One event forwarded from the connection loop to the supervisor.
#[derive(Debug)]
pub enum BridgeEvent {
    /// A control envelope not consumed by the loop's own framing.
    Envelope(Box<ControlEnvelope>),
    /// Only after the connection loop has checked the session phase.
    Sync {
        ticket: u64,
        envelope: Box<ControlEnvelope>,
    },
    /// Link-state transition (`true` after WS connect, before auth).
    ConnectionState(bool),
    /// A verified `EndpointsUpdate` was applied by the loop.
    EndpointsUpdated {
        endpoints: Vec<String>,
        pins_hex: Vec<String>,
    },
}

/// [`ControlHandler`] that forwards into the supervisor's mpsc.
#[derive(Clone)]
pub struct BridgeHandler {
    tx: mpsc::Sender<BridgeEvent>,
    dropped: Arc<AtomicU64>,
    pub(super) on_link: Option<Arc<dyn Fn(bool) + Send + Sync>>,
}

impl BridgeHandler {
    #[must_use]
    pub fn new(tx: mpsc::Sender<BridgeEvent>) -> Self {
        Self {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
            on_link: None,
        }
    }

    /// Events dropped because the bounded bridge queue was full or
    /// closed (observability/test seam; clones share the counter).
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Build a handler plus its receiver with the given capacity
    /// (clamped to at least 1).
    #[must_use]
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<BridgeEvent>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (Self::new(tx), rx)
    }

    fn forward(&self, event: BridgeEvent, kind: &'static str, critical: bool) -> bool {
        match self.tx.try_send(event) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if critical {
                    tracing::error!(
                        kind,
                        dropped,
                        "supervisor bridge queue full; dropping synchronization event (supervisor is behind)"
                    );
                } else {
                    tracing::warn!(
                        kind,
                        dropped,
                        "supervisor bridge queue full; dropping event (supervisor is behind)"
                    );
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if critical {
                    tracing::error!(
                        kind,
                        dropped,
                        "supervisor bridge closed; dropping synchronization event"
                    );
                } else {
                    tracing::warn!(kind, dropped, "supervisor bridge closed; dropping event");
                }
            }
        }
        false
    }
}

impl ControlHandler for BridgeHandler {
    fn on_sync<'a>(
        &'a self,
        envelope: ControlEnvelope,
        ticket: u64,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        let kind = envelope.payload.as_ref().map_or("none", payload_kind);
        Box::pin(async move {
            self.forward(
                BridgeEvent::Sync {
                    ticket,
                    envelope: Box::new(envelope),
                },
                kind,
                true,
            )
        })
    }

    fn on_envelope<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let kind = envelope.payload.as_ref().map_or("none", payload_kind);
        // Snapshot classes are must-not-lose: a dropped one needs a
        // panel resend, so drops log at error (everything else warn).
        let critical = matches!(
            envelope.payload,
            Some(Payload::FullSnapshot(_) | Payload::SignedDeltaBatch(_))
        );
        Box::pin(async move {
            self.forward(BridgeEvent::Envelope(Box::new(envelope)), kind, critical);
        })
    }

    fn on_connection_state<'a>(
        &'a self,
        connected: bool,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        // Transport admission must observe the new state even if the event
        // queue is saturated or the supervisor is blocked on a WAL sync.
        if let Some(update) = &self.on_link {
            update(connected);
        }
        Box::pin(async move {
            self.forward(
                BridgeEvent::ConnectionState(connected),
                if connected { "link_up" } else { "link_down" },
                false,
            );
        })
    }

    fn on_endpoints_updated<'a>(
        &'a self,
        endpoints: &[String],
        pins_hex: &[String],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let endpoints = endpoints.to_vec();
        let pins_hex = pins_hex.to_vec();
        Box::pin(async move {
            self.forward(
                BridgeEvent::EndpointsUpdated {
                    endpoints,
                    pins_hex,
                },
                "endpoints_updated",
                false,
            );
        })
    }
}

#[cfg(test)]
#[tokio::test]
async fn link_transitions_precede_even_a_saturated_supervisor_queue() {
    use std::sync::atomic::AtomicBool;

    let (mut handler, _rx) = BridgeHandler::channel(1);
    let online = Arc::new(AtomicBool::new(true));
    let observer = Arc::clone(&online);
    handler.on_link = Some(Arc::new(move |up| observer.store(up, Ordering::Release)));
    handler.on_connection_state(false).await;
    assert!(!online.load(Ordering::Acquire));
    handler.on_connection_state(true).await;
    assert_eq!(handler.dropped_count(), 1);
    assert!(online.load(Ordering::Acquire));
}
