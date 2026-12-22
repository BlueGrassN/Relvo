//! Control loop driver: failover-order dialing, the auth/resume
//! session state machine, outbound draining, and heartbeats.

use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::ControlEnvelope;
use relvo_proto::v1::control_envelope::Payload;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::proxy_dial::Endpoint;

use super::backoff::SessionProgress;
use super::handle::{Phase, handle_envelope};
use super::tungstenite::TungsteniteConnection;
use super::{ConnError, ControlLoop, now_unix};

/// Bound on one WS handshake (client side).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// One stalled status write ends the session and triggers resume.
const STATUS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on remembered challenge nonces (loop lifetime); beyond it,
/// new challenges fail closed instead of evicting replay memory.
pub(super) const MAX_SEEN_NONCES: usize = 8192;

/// Outcome of one dialed session.
enum SessionEnd {
    /// Shutdown was signaled; the outer loop returns.
    Shutdown,
    /// Preserve a failed persistence result across subsequent frames.
    Closed(SessionProgress),
}

/// Outer reconnect loop: endpoints in failover order, jittered
/// exponential backoff between cycles, hot-swapped endpoint list
/// re-read every cycle. Dial-stage failures try the next endpoint
/// immediately until every endpoint was tried once, then back off
/// (finding 6). Returns `Ok` on shutdown, `Err` only when no
/// endpoint is configured at all.
pub(super) async fn run_loop(control: Arc<ControlLoop>) -> Result<(), ConnError> {
    let mut outbound_rx = take_receiver(&control)?;
    let mut attempt: u32 = 0;
    let mut cursor: usize = 0;
    let mut dial_streak: usize = 0;
    let mut previous = Vec::new();
    loop {
        if control.link.is_stopped() {
            return Ok(());
        }
        let urls = control.link.current_endpoints().await;
        if urls.is_empty() {
            return Err(ConnError::NoEndpoints);
        }
        // A signed reorder takes effect at its preferred endpoint even if
        // the last successful session was midway through a different list.
        if previous != urls {
            previous.clone_from(&urls);
            cursor = 0;
            dial_streak = 0;
        }
        let endpoint_count = urls.len();
        let url = urls[cursor % endpoint_count].clone();
        cursor = cursor.wrapping_add(1);
        match run_session(&control, &mut outbound_rx, &url).await {
            Ok(SessionEnd::Shutdown) => return Ok(()),
            Ok(SessionEnd::Closed(progress)) => {
                dial_streak = 0;
                let delay =
                    progress.delay(&control.config.backoff, &mut attempt, (control.jitter)());
                if sleep_or_shutdown(&control, delay).await {
                    return Ok(());
                }
            }
            Err(error) => {
                // Dial/handshake stage failed before any session:
                // fail over to the next endpoint immediately; only
                // back off after every endpoint was tried once.
                tracing::debug!(error = %error, "control dial failed; failing over");
                dial_streak += 1;
                if dial_streak < endpoint_count {
                    continue;
                }
                dial_streak = 0;
                let delay = control.config.backoff.delay(attempt, (control.jitter)());
                attempt = attempt.saturating_add(1);
                if sleep_or_shutdown(&control, delay).await {
                    return Ok(());
                }
            }
        }
    }
}

/// Subscribe before reading the sticky stop flag. A concurrent `notify_waiters`
/// is then observed even if stop falls between the flag read and the first poll.
async fn stopped(control: &ControlLoop) {
    let notified = control.link.shutdown.notified();
    if !control.link.is_stopped() {
        notified.await;
    }
}

async fn sleep_or_shutdown(control: &ControlLoop, delay: Duration) -> bool {
    tokio::select! {
        biased;
        () = stopped(control) => true,
        () = tokio::time::sleep(delay) => false,
    }
}

fn take_receiver(control: &ControlLoop) -> Result<mpsc::Receiver<ControlEnvelope>, ConnError> {
    control
        .outbound_rx
        .lock()
        .map_err(|_| ConnError::Transport)?
        .take()
        .ok_or(ConnError::Transport)
}

/// One connection attempt. `Err` means the dial/handshake stage
/// failed (no session existed); established sessions always return
/// `Ok(SessionEnd)` so the outer loop can apply failover policy.
async fn run_session(
    control: &Arc<ControlLoop>,
    outbound_rx: &mut mpsc::Receiver<ControlEnvelope>,
    url: &str,
) -> Result<SessionEnd, ConnError> {
    let endpoint = Endpoint::parse(url).map_err(|_| ConnError::InvalidEndpoint)?;
    let (pins, panel_key) = {
        let state = control.link.state.read().await;
        (state.pins.clone(), state.panel_key)
    };
    // The dial and handshake own the unestablished socket. Drop them directly
    // on stop, leaving no detached connection attempt or pending writes.
    let connect = async {
        let stream = control
            .dialer
            .dial(&endpoint, &pins)
            .await
            .map_err(ConnError::from)?;
        timeout(
            HANDSHAKE_TIMEOUT,
            TungsteniteConnection::client_handshake(
                stream,
                &endpoint,
                control.config.max_frame_bytes,
            ),
        )
        .await
        .map_err(|_| ConnError::Transport)?
    };
    let mut ws = tokio::select! {
        biased;
        () = stopped(control) => return Ok(SessionEnd::Shutdown),
        result = connect => result?,
    };
    control.handler.on_connection_state(true).await;
    let mut progress = SessionProgress::Negotiating;
    // Disconnect, task abort and handshake failures all revoke the offer.
    let guard = control.probes.as_ref().map(|probes| probes.guard());
    let result = session_loop(control, outbound_rx, &mut ws, panel_key, &mut progress).await;
    drop(guard);
    control.handler.on_connection_state(false).await;
    Ok(match result {
        Ok(()) => SessionEnd::Shutdown,
        Err(_) => SessionEnd::Closed(progress),
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "one select loop over phases, queues, heartbeat"
)]
async fn session_loop(
    control: &Arc<ControlLoop>,
    outbound_rx: &mut mpsc::Receiver<ControlEnvelope>,
    ws: &mut TungsteniteConnection,
    panel_key: Option<VerifyingKey>,
    progress: &mut SessionProgress,
) -> Result<(), ConnError> {
    let mut phase = Phase::AwaitingChallenge;
    let mut last_applied_ticket = None;
    let mut panel_key = panel_key;
    let mut resume_local: Option<super::ResumeState> = None;
    let mut session_epoch = String::new();
    // Hoisted heartbeat timer (finding 5): created once per session,
    // first tick consumed so heartbeat is interval-paced, not
    // idle/starved by traffic. Skip missed ticks (no burst replay).
    let mut heartbeat = match control.config.heartbeat_interval {
        Some(interval) => {
            let mut timer = tokio::time::interval(interval);
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            timer.tick().await;
            Some(timer)
        }
        None => None,
    };
    loop {
        if control.link.is_stopped() {
            return Ok(());
        }
        tokio::select! {
            biased;
            () = stopped(control) => return Ok(()),
            () = async {
                match (&mut heartbeat, phase) {
                    (Some(timer), Phase::Steady) => {
                        timer.tick().await;
                    }
                    _ => std::future::pending().await,
                }
            } => {
                let local = control.resume.resume_state();
                let now = now_unix();
                let envelope = super::make_envelope(
                    Payload::Heartbeat(relvo_proto::v1::Heartbeat {
                        unix_ts: now,
                        config_version: local.config_version,
                        crl_version: local.crl_version,
                        refresh_crl: control.crl_target().is_some_and(|target| target.refresh_due(&session_epoch, now)),
                    }),
                    "", "", now,
                );
                send_envelope(ws, &envelope).await?;
            }
            () = control.request_full.notified(), if phase == Phase::Steady => {
                // Deliberately omit the baseline. Build at send time so a
                // reconnect cannot leak the previous diagnostic session ID.
                let state = super::ResumeState {
                    crl_version: control.resume.resume_state().crl_version,
                    ..Default::default()
                };
                let session = control.probes.as_ref().and_then(|probes| probes.session());
                send_envelope(ws, &super::handle::resume_envelope(&state, session)).await?;
            }
            incoming = ws.recv_message() => {
                let bytes = incoming?;
                if bytes.len() > control.config.max_frame_bytes {
                    return Err(ConnError::Transport);
                }
                let envelope = ControlEnvelope::decode(bytes.as_slice())
                    .map_err(|_| ConnError::Transport)?;
                let persist_failed = phase == Phase::Steady
                    && SessionProgress::is_persistence_error(envelope.payload.as_ref());
                handle_envelope(
                    control, ws, envelope, &mut phase,
                    &mut panel_key, &mut resume_local, &mut session_epoch,
                )
                .await?;
                if phase == Phase::Steady {
                    progress.note_steady_frame(persist_failed);
                }
            }
            // Outbound + heartbeat are gated on Steady (finding 3):
            // pre-auth, envelopes stay queued across reconnects and
            // are never dequeued, so `try_send` Ok(true) is never
            // consumed by a session that then fails auth, and
            // ordering versus ResumeCheck is guaranteed (the queue
            // only drains after the resume outcome).
            outbound = async {
                if phase == Phase::Steady {
                    outbound_rx.recv().await
                } else {
                    std::future::pending().await
                }
            } => {
                let envelope = outbound.ok_or(ConnError::Transport)?;
                if let Err(error) = send_envelope(ws, &envelope).await {
                    // Requeue once so a failed send does not lose a
                    // queued envelope that `try_send` accepted; the
                    // session is ending either way.
                    match control.link.sender().try_send(envelope) {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::debug!("droppable envelope shed on requeue after send failure");
                        }
                        Err(requeue_error) => {
                            tracing::warn!(error = %requeue_error, "could not requeue envelope after send failure");
                        }
                    }
                    return Err(error);
                }
            }
            // One ACK per turn. The socket itself applies backpressure.
            // Higher-priority control messages and heartbeats can interleave.
            (ticket, report) = control.reports.next(), if phase == Phase::Steady => {
                let sent = tokio::select! {
                    () = stopped(control) => return Ok(()),
                    sent = timeout(STATUS_WRITE_TIMEOUT, send_envelope(ws, &report)) => sent,
                };
                let error = match sent {
                    Ok(Ok(())) => {
                        if last_applied_ticket != Some(ticket)
                            && let Some(Payload::RouteStatusReport(row)) = &report.payload
                            && row.sync_state == i32::from(relvo_proto::v1::SyncState::Applied)
                            && row.error.is_none()
                        {
                            last_applied_ticket = Some(ticket);
                            tracing::debug!(
                                target: "relvo_agent::status_timing",
                                config_version = row.version,
                                monotonic_us = relvo_core::sockopt::listener_elapsed_us(),
                                rule_id = %row.rule_id,
                                "first applied status written"
                            );
                        }
                        continue;
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "route report write failed; reconnecting");
                        error
                    }
                    Err(error) => {
                        tracing::warn!(%error, "route report write timed out; reconnecting");
                        ConnError::Transport
                    }
                };
                control.reports.retry(ticket, report);
                return Err(error);
            }
        }
    }
}

pub(super) async fn send_envelope(
    ws: &mut TungsteniteConnection,
    envelope: &ControlEnvelope,
) -> Result<(), ConnError> {
    let bytes = envelope.encode_to_vec();
    ws.send_message(&bytes).await
}
