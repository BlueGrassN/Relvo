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
    let Some((node_id, accepted)) =
        auth::authenticate(&hub, &mut inbound, &outbound, &nonce, &mut peer).await
    else {
        return;
    };
    let lock = hub.push_lock(node_id);
    let session_id = Uuid::new_v4();
    let mut close_rx: watch::Receiver<bool> = {
        let mut owner = lock.lock().await;
        // A process restart can reuse the same config version and hash
        // even if the OS refuses to bind its port this time.
        if let Err(error) = hub.statuses.end_session(node_id).await {
            tracing::error!(%node_id, %error, "could not invalidate prior listener reports");
            return;
        }
        if !queue(&hub, None, &outbound, accepted) {
            return;
        }
        let slot = hub.open_slot(node_id, outbound.clone(), session_id);
        let event = if owner.replace(session_id).is_none() {
            "node_online"
        } else {
            // The previous slot was superseded without a reachability
            // transition. Keep this separate from offline/online alerts.
            "node_control_replaced"
        };
        publish(
            &hub,
            event,
            Some(node_id),
            serde_json::json!({"node_id":node_id,"status":"online"}),
        )
        .await;
        slot
    };
    let mut last_seen = Instant::now();
    let heartbeat_window = hub.limits.heartbeat_interval * hub.limits.heartbeat_misses.max(1);
    let mut deferred = handlers::status::buffer::Buffer::default();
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
            message = deferred.recv(&mut inbound, |item| {
                handlers::status::buffer::Message::capture(&hub, node_id, &outbound, item)
            }) => {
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
    let mut owner = lock.lock().await;
    // A forced disconnect may have removed the slot. Only its last owner
    // can clear reports, pending work and presence, exactly once.
    if *owner == Some(session_id) {
        *owner = None;
        if let Err(error) = hub.statuses.end_session(node_id).await {
            tracing::error!(%node_id, %error, "listener invalidation failed at disconnect");
        }
        hub.close_slot_if_current(node_id, &outbound);
        hub.pending.remove_node(node_id);
        // The owner check suppresses stale sessions replaced on reconnect.
        publish(
            &hub,
            "node_offline",
            Some(node_id),
            serde_json::json!({"node_id":node_id,"status":"offline"}),
        )
        .await;
    }
    drop(owner);
    // `sent` baseline is retained: a reconnect's ResumeCheck hash
    // must match the tracked expected hash before any 304/delta.
}

/// Steady-state dispatch. Returns `false` when the session must
/// close (outbound failure, disconnect or status replay). Otherwise keep the
/// connection open, replying `ErrorDetail` where the protocol has
/// a reply slot.
async fn handle_steady(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    first: handlers::status::buffer::Message,
    inbound: &mut mpsc::Receiver<ControlEnvelope>,
    deferred: &mut handlers::status::buffer::Buffer,
) -> bool {
    let envelope = &first.envelope;
    let Some(payload) = &envelope.payload else {
        return handle_extension(hub, node_id, outbound, envelope).await;
    };
    match payload {
        Payload::ResumeCheck(check) => {
            resume::resume_offers(hub, node_id, outbound, envelope, check).await
        }
        Payload::RouteStatusReport(_) => {
            deferred
                .handle(hub, node_id, outbound, first, inbound)
                .await
        }
        Payload::TrafficPageFrame(frame) => {
            handlers::handle_traffic_page(hub, node_id, outbound, envelope, frame).await
        }
        Payload::TrafficBatchReport(report) => {
            handlers::handle_traffic(hub, node_id, outbound, envelope, report).await
        }
        Payload::NodeMetrics(metrics) => {
            let Some(slot) = hub
                .slot(node_id)
                .filter(|slot| slot.tx.same_channel(outbound))
            else {
                return false;
            };
            handlers::handle_metrics(hub, node_id, slot.session_id, metrics).await;
            true
        }
        Payload::Heartbeat(heartbeat) => {
            handlers::handle_heartbeat(hub, node_id, outbound, heartbeat)
        }
        Payload::DiagThroughputReady(_) => throughput_ready(hub, node_id, outbound, envelope),
        Payload::DiagProgressEvent(event) => {
            handlers::handle_diag_progress(hub, node_id, envelope, event).await
        }
        Payload::ReachabilityProbeResult(result) => {
            handlers::handle_reachability(hub, node_id, envelope, result).await
        }
        Payload::RingLogSnapshot(snapshot) => {
            ring_log_snapshot(hub, node_id, envelope, snapshot).await
        }
        Payload::CaRotation(report) => {
            if !hub
                .slot(node_id)
                .is_some_and(|slot| slot.tx.same_channel(outbound))
            {
                return false;
            }
            match hub.certs.rotate(node_id, &envelope.msg_id, report).await {
                Ok(Some(change)) => queue(
                    hub,
                    Some(node_id),
                    outbound,
                    reply_envelope(envelope, Payload::CaRotation(change)),
                ),
                Ok(None) => true,
                Err(error) => {
                    tracing::warn!(%node_id, reason = ?error.code, "CA rotation report rejected");
                    true
                }
            }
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

async fn handle_extension(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: &ControlEnvelope,
) -> bool {
    if let Some(result) = hub.receive_report(node_id, outbound, envelope).await {
        return result;
    }
    if let Some(result) = super::flow::dispatch(hub, node_id, outbound, envelope).await {
        return result;
    }
    tracing::warn!(node_id = %node_id, "agent sent envelope without payload");
    queue(
        hub,
        Some(node_id),
        outbound,
        reply_envelope(
            envelope,
            error_detail("unknown_payload", "envelope carries no payload"),
        ),
    )
}

fn throughput_ready(
    hub: &Hub,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: &ControlEnvelope,
) -> bool {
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

async fn ring_log_snapshot(
    hub: &Hub,
    node_id: Uuid,
    envelope: &ControlEnvelope,
    snapshot: &relvo_proto::v1::RingLogSnapshot,
) -> bool {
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
