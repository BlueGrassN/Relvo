//! Single-owner supervisor event loop and bounded shutdown.

use super::assembly::{spawn_signal_watcher, wait_signal};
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

type ControlResult = Result<Result<(), ConnError>, tokio::task::JoinError>;

fn delayed_interval(period: Duration) -> tokio::time::Interval {
    tokio::time::interval_at(tokio::time::Instant::now() + period, period)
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
    let upgrade_ready = if startup_ready {
        match crate::updater::watchdog::ready::publish(&state.runtime.config().state_dir, replayed)
        {
            Ok(handle) => handle,
            Err(error) => {
                warn!(%error, "could not confirm post-upgrade startup");
                None
            }
        }
    } else {
        None
    };
    let mut control_handle = tokio::spawn(control.clone().run());
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    spawn_signal_watcher(shutdown_tx);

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
            () = wait_signal(&mut shutdown_rx) => {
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
                if tunnel::ensure_listening(&mut state.runtime, &mut state.tunnel_tasks, &state.tunnel_factory).await && state.link.is_connected() {
                    state.tunnel_recovery.recovered(&state.reports, now_unix());
                }
            }
            result = &mut control_handle => {
                control_result = Some(result);
                break;
            }
        }
        if state.runtime.snapshot_resync_due() {
            control.request_full.notify_one();
        }
    }

    #[cfg(target_os = "linux")]
    drop(upgrade_ready);
    stop(state, control, control_handle, control_result).await
}

async fn stop(
    mut state: State,
    control: Arc<ControlLoop>,
    mut control_handle: tokio::task::JoinHandle<Result<(), ConnError>>,
    mut control_result: Option<ControlResult>,
) -> Result<(), SupervisorError> {
    let control_link = control.link();
    // Graceful cleanup: stop the loop, drop tunnel listeners, await
    // the loop (bounded), stop forwarding, then force-flush into the WAL.
    control_link.stop();
    tunnel::stop_listeners(std::mem::take(&mut state.tunnel_tasks)).await;
    if control_result.is_none() {
        if let Ok(result) = tokio::time::timeout(CONTROL_STOP_TIMEOUT, &mut control_handle).await {
            control_result = Some(result);
        } else {
            warn!("control loop did not stop within bound; aborting");
            control_handle.abort();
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
