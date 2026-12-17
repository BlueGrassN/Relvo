//! Session core: the channel transport state machine shared by the
//! axum WS adapter (`ws.rs`) and in-process tests.
//!
//! Phases: `Challenge` (panel speaks first, 32B nonce) ->
//! `AuthResponse` verification (node key lookup, epoch echo,
//! `relvo_crypto::verify_challenge`: ±60s skew + single-use nonce
//! consume) -> steady dispatch (handlers in `handlers.rs`).
//! Pre-auth, anything but a valid `AuthResponse` closes the
//! session. Post-auth, unknown payloads get an `ErrorDetail` reply
//! and the connection survives (proto evolution must not kill
//! established agents); auth failures are always fatal and report
//! a generic reason (no oracle).

use std::sync::Arc;
use std::time::Instant;

use crate::services::ca::control::ControlPeer;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{Challenge, ControlEnvelope};

use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use super::handlers;
use super::handlers::{error_detail, publish, queue};
use super::{make_envelope, reply_envelope};
use crate::hub::Hub;
use crate::hub::seams::now_unix;

mod auth;
mod resume;

async fn peer_closed(peer: &mut Option<ControlPeer>) {
    match peer {
        Some(bound) => bound.closed().await,
        None => std::future::pending().await,
    }
}

fn random_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    nonce[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    nonce[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    nonce
}

/// Run one agent session to completion (channel transport).
pub(crate) async fn run_session(
    hub: Arc<Hub>,
    mut inbound: mpsc::Receiver<ControlEnvelope>,
    outbound: mpsc::Sender<ControlEnvelope>,
    mut peer: Option<ControlPeer>,
) {
    let nonce = random_nonce();
    let challenge = Challenge {
        nonce: nonce.to_vec(),
        server_unix: now_unix(),
        cluster_epoch: hub.cluster_epoch.clone(),
    };
    if !queue(
        &hub,
        None,
        &outbound,
        make_envelope(Payload::Challenge(challenge), "", ""),
    ) {
        return;
    }
    let Some(node_id) = auth::authenticate(&hub, &mut inbound, &outbound, &nonce, &mut peer).await
    else {
        return;
    };
    let lock = hub.push_lock(node_id);
    let mut close_rx: watch::Receiver<bool> = {
        let _guard = lock.lock().await;
        hub.open_slot(node_id, outbound.clone())
    };
    let mut last_seen = Instant::now();
    let heartbeat_window = hub.limits.heartbeat_interval * hub.limits.heartbeat_misses.max(1);
    let mut deferred = None;
    loop {
        let deadline = last_seen + heartbeat_window;
        tokio::select! {
            biased;
            () = peer_closed(&mut peer) => break,
            changed = close_rx.changed() => {
                if changed.is_ok() && *close_rx.borrow() {
                    break;
                }
                if changed.is_err() {
                    break;
                }
            }
            message = async {
                match deferred.take() {
                    Some(next) => Some(next),
                    None => inbound.recv().await,
                }
            } => {
                let Some(envelope) = message else { break };
                last_seen = Instant::now();
                if !handle_steady(&hub, node_id, &outbound, envelope, &mut inbound, &mut deferred).await {
                    break;
                }
            }
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                tracing::info!(node_id = %node_id, "hub heartbeat timeout; closing agent session");
                break;
            }
        }
    }
    let _guard = lock.lock().await;
    if hub
        .slot(node_id)
        .is_some_and(|slot| slot.tx.same_channel(&outbound))
    {
        hub.close_slot_if_current(node_id, &outbound);
        hub.pending.remove_node(node_id);
    }
    // `sent` baseline is retained: a reconnect's ResumeCheck hash
    // must match the tracked expected hash before any 304/delta.
}

/// Steady-state dispatch. Returns `false` when the session must
/// close (outbound failure, disconnect or status replay). Otherwise keep the
/// connection open, replying `ErrorDetail` where the protocol has
/// a reply slot.
pub(crate) async fn handle_steady(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    first: ControlEnvelope,
    inbound: &mut mpsc::Receiver<ControlEnvelope>,
    deferred: &mut Option<ControlEnvelope>,
) -> bool {
    let envelope = &first;
    let Some(payload) = &envelope.payload else {
        tracing::warn!(node_id = %node_id, "agent sent envelope without payload");
        return queue(
            hub,
            Some(node_id),
            outbound,
            reply_envelope(
                envelope,
                error_detail("unknown_payload", "envelope carries no payload"),
            ),
        );
    };
    match payload {
        Payload::ResumeCheck(check) => {
            resume::resume_offers(hub, node_id, outbound, envelope, check).await
        }
        Payload::RouteStatusReport(_) => {
            handlers::status::handle(hub, node_id, outbound, first, inbound, deferred).await
        }
        Payload::TrafficBatchReport(report) => {
            handlers::handle_traffic(hub, node_id, outbound, envelope, report).await
        }
        Payload::NodeMetrics(metrics) => {
            handlers::handle_metrics(hub, node_id, metrics).await;
            true
        }
        Payload::Heartbeat(heartbeat) => {
            handlers::handle_heartbeat(hub, node_id, outbound, heartbeat)
        }
        Payload::DiagThroughputReady(_) => {
            if !hub
                .slot(node_id)
                .is_some_and(|slot| slot.tx.same_channel(outbound))
            {
                return false;
            }
            if !hub.pending.deliver(node_id, envelope, "", None) {
                tracing::debug!(%node_id, "throughput readiness without waiter dropped");
            }
            true
        }
        Payload::DiagProgressEvent(event) => {
            handlers::handle_diag_progress(hub, node_id, envelope, event).await
        }
        Payload::ReachabilityProbeResult(result) => {
            handlers::handle_reachability(hub, node_id, envelope, result).await
        }
        Payload::RingLogSnapshot(snapshot) => {
            let delivered = hub.pending.deliver(node_id, envelope, "", None);
            if !delivered {
                tracing::debug!(node_id = %node_id, "ring-log snapshot without waiter dropped");
            }
            publish(
                hub,
                "ringlog.snapshot",
                Some(node_id),
                serde_json::json!({
                    "node_id": snapshot.node_id,
                    "entries": snapshot.entries.len(),
                }),
            )
            .await;
            true
        }
        Payload::CertRenewRequest(request) => {
            handlers::handle_cert_renew(hub, node_id, outbound, envelope, request).await
        }
        Payload::UpgradeStatusReport(report) => {
            handlers::handle_upgrade_status(hub, node_id, report).await;
            true
        }
        // Hub->agent direction payloads (and agent ErrorDetail):
        // known-benign noise on this side; log and survive.
        Payload::Challenge(_)
        | Payload::AuthResponse(_)
        | Payload::AuthResult(_)
        | Payload::UpToDate(_)
        | Payload::SignedDeltaBatch(_)
        | Payload::FullSnapshot(_)
        | Payload::CrlUpdate(_)
        | Payload::EndpointsUpdate(_)
        | Payload::QuotaBudgetHint(_)
        | Payload::DiagTaskRequest(_)
        | Payload::DiagThroughputCommand(_)
        | Payload::ReachabilityProbeRequest(_)
        | Payload::RingLogRequest(_)
        | Payload::UpgradeTask(_)
        | Payload::TrafficBatchAck(_)
        | Payload::CertRenewResponse(_)
        | Payload::ErrorDetail(_) => {
            if let Payload::ErrorDetail(err) = payload {
                tracing::warn!(node_id = %node_id, code = %err.code, "agent reported error detail");
            } else {
                tracing::debug!(node_id = %node_id, "unexpected hub-direction payload from agent; ignored");
            }
            true
        }
    }
}
