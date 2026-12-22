//! Single-owner supervisor event loop and bounded shutdown.

use super::assembly::wait_signal;
use super::{BridgeEvent, State, SupervisorError, tunnel};
use crate::conn::{ConnError, ControlLoop, now_unix};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

/// Check for quota/byte pressure between mandatory reporting deadlines.
const TRAFFIC_PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// WAL compaction ticker cadence.
const COMPACT_INTERVAL: Duration = Duration::from_secs(60);
/// Bound on awaiting the control loop after stop is signaled.
const CONTROL_STOP_TIMEOUT: Duration = Duration::from_secs(5);

impl Drop for State {
    fn drop(&mut self) {
        // The normal stop path has already drained and joined these tasks.
        // Cancellation must not leave listeners holding a retired identity.
        for task in self.tunnel_tasks.values() {
            task.abort();
        }
    }
}

type ControlResult = Result<Result<(), ConnError>, tokio::task::JoinError>;

fn delayed_interval(period: Duration) -> tokio::time::Interval {
    tokio::time::interval_at(tokio::time::Instant::now() + period, period)
}

#[cfg(target_os = "linux")]
fn publish_startup(
    state: &State,
    startup_ready: bool,
    replayed: bool,
) -> Option<crate::updater::watchdog::ready::ServiceReady> {
    if startup_ready {
        match crate::updater::watchdog::ready::publish(
            &state.runtime.config().state_dir,
            replayed,
            state.link.clone(),
        ) {
            Ok(handle) => handle,
            Err(error) => {
                warn!(%error, "could not confirm post-upgrade startup");
                None
            }
        }
    } else {
        None
    }
}

pub(super) async fn run(
    mut state: State,
    control: Arc<ControlLoop>,
    mut bridge_rx: tokio::sync::mpsc::Receiver<BridgeEvent>,
    startup_ready: bool,
    replayed: bool,
) -> Result<(), SupervisorError> {
    #[cfg(not(target_os = "linux"))]
    let _ = (startup_ready, replayed);
    #[cfg(target_os = "linux")]
    let upgrade_ready = publish_startup(&state, startup_ready, replayed);
    // A dropped JoinHandle detaches a still-authenticated connection.
    // JoinSet cancels it if the supervisor future is cancelled mid-session.
    let mut control_task = tokio::task::JoinSet::new();
    control_task.spawn(control.clone().run());
    let signal = wait_signal();
    tokio::pin!(signal);

    let sample_interval = state.runtime.config().sample_interval;
    let metrics_interval = state.runtime.config().metrics_interval;
    let mut sample_tick = delayed_interval(sample_interval);
    sample_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut early_tick = delayed_interval(TRAFFIC_PROBE_INTERVAL);
    early_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut metrics_tick = delayed_interval(metrics_interval);
    let mut compact_tick = delayed_interval(COMPACT_INTERVAL);

    let mut control_result = None;
    loop {
        tokio::select! {
            biased;
            () = &mut signal => {
                info!("shutdown signal received; draining agent");
                break;
            }
            () = tunnel::wait_for_expiry(state.runtime.ingress_grant_deadline()) => {
                state.retire_expired_grants().await;
            }
            _ = sample_tick.tick() => {
                if let Err(error) = state.runtime.flush_periodic_traffic(now_unix()).await {
                    error!(error = %error, "periodic traffic flush failed");
                }
                state.enforce_offline_cap().await;
            }
            _ = early_tick.tick() => {
                if state.listener_recovery_due() {
                    state.recover_listeners().await;
                }
                if let Err(error) = state.runtime.retry_pending().await {
                    error!(%error, "traffic retry failed");
                }
                if sample_interval > TRAFFIC_PROBE_INTERVAL
                    && let Err(error) = state.runtime.check_early_traffic(now_unix()).await {
                    error!(error = %error, "early traffic flush failed");
                }
            }
            event = bridge_rx.recv() => {
                match event {
                    Some(BridgeEvent::Sync { ticket, envelope }) => {
                        state.on_sync(ticket, &envelope).await;
                    }
                    Some(BridgeEvent::Envelope(envelope)) => {
                        state.on_envelope(&envelope).await;
                    }
                    Some(BridgeEvent::ConnectionState(connected)) => {
                        state.on_connection_state(connected).await;
                    }
                    Some(BridgeEvent::EndpointsUpdated { endpoints, pins_hex: _ }) => {
                        state.on_endpoints_updated(&endpoints).await;
                    }
                    None => {
                        info!("supervisor bridge closed; shutting down");
                        break;
                    }
                }
            }
            _ = metrics_tick.tick() => {
                state.runtime.send_metrics(now_unix());
            }
            _ = compact_tick.tick() => {
                if let Err(error) = state.runtime.compact_wal(now_unix()).await {
                    error!(error = %error, "periodic WAL compaction failed");
                }
                state.on_cert_tick();
                state.poll_rotation();
                state.recover_listeners().await;
            }
            result = control_task.join_next() => {
                control_result = result;
                break;
            }
        }
        if state.runtime.snapshot_resync_due() {
            control.request_full.notify_one();
        }
    }

    #[cfg(target_os = "linux")]
    drop(upgrade_ready);
    stop(state, control, control_task, control_result).await
}

async fn stop(
    mut state: State,
    control: Arc<ControlLoop>,
    mut control_task: tokio::task::JoinSet<Result<(), ConnError>>,
    mut control_result: Option<ControlResult>,
) -> Result<(), SupervisorError> {
    let control_link = control.link();
    // Graceful cleanup: stop the loop, drop tunnel listeners, await
    // the loop (bounded), stop forwarding, then force-flush into the WAL.
    control_link.stop();
    tunnel::stop_listeners(std::mem::take(&mut state.tunnel_tasks)).await;
    if control_result.is_none() {
        if let Ok(result) =
            tokio::time::timeout(CONTROL_STOP_TIMEOUT, control_task.join_next()).await
        {
            control_result = result;
        } else {
            warn!("control loop did not stop within bound; aborting");
            control_task.shutdown().await;
        }
    }
    let mut outcome: Result<(), SupervisorError> = match control_result {
        None | Some(Ok(Ok(())) | Err(_)) => Ok(()),
        Some(Ok(Err(error))) => Err(SupervisorError::Conn(error)),
    };
    if let Err(error) = state.runtime.shutdown_and_flush().await {
        error!(error = %error, "forwarding shutdown or final traffic flush failed");
        if outcome.is_ok() {
            outcome = Err(SupervisorError::Runtime(error));
        }
    }
    match &outcome {
        Ok(()) => info!("agent supervisor stopped cleanly"),
        Err(error) => error!(error = %error, "agent supervisor stopped with error"),
    }
    outcome
}
