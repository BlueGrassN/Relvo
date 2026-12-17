//! Tunnel listener accept loops for the supervisor (`P0-1`).
//!
//! One spawned task per `TunnelListener`: the task owns the listener
//! and loops on `TunnelServerModule::accept`, which itself spawns
//! per-connection handling (slow handshakes never block accepting).
//! Rotation duty (see `RuntimeApplyReport`): on `tunnel_rotated` all
//! accept tasks are aborted and awaited — dropping their listeners —
//! before `listen_tunnel()` re-binds on the rotated server; on
//! `tunnel_stale` the server is first reinstalled via the retained
//! factory. Aborting and awaiting (bounded) guarantees the old
//! listener is released before the re-listen bind.

use std::time::Duration;

use relvo_proto::v1::{ErrorDetail, RouteNodeStatusReport, SyncState, TunnelRole};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

use crate::runtime::{AgentRuntime, RuntimeApplyReport, RuntimeError, TunnelFactory};

/// Bound on awaiting one aborted accept task before moving on.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Wake even if the panel is disconnected. Recheck the wall clock on long
/// sleeps so a forward clock adjustment cannot indefinitely retain a flow.
pub(super) async fn wait_for_expiry(deadline: Option<i64>) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let Some(deadline) = deadline else {
        return std::future::pending().await;
    };
    let deadline = Duration::from_secs(u64::try_from(deadline).unwrap_or(0));
    loop {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        if now >= deadline {
            return;
        }
        tokio::time::sleep(deadline.saturating_sub(now).min(Duration::from_secs(1))).await;
    }
}

impl super::State {
    pub(super) async fn retire_expired_grants(&mut self) {
        match self.runtime.retire_expired_grants().await {
            Ok(true) => {
                stop_listeners(std::mem::take(&mut self.tunnel_tasks)).await;
                if !self.runtime.config().tunnel_listens.is_empty()
                    && !ensure_listening(
                        &mut self.runtime,
                        &mut self.tunnel_tasks,
                        &self.tunnel_factory,
                    )
                    .await
                {
                    warn!("listeners unavailable after grant expiry");
                }
            }
            Ok(false) => {}
            Err(error) => warn!(%error, "grant expiry reconciliation failed"),
        }
    }
}

enum Listener {
    Ordinary(relvo_core::tunnel_server::TunnelListener),
    Registered(relvo_core::tunnel_server::diagnostic::RegisteredListener<'static>),
}

/// Bind configured tunnel listeners and spawn one accept loop each.
pub(super) async fn spawn_listeners(
    runtime: &AgentRuntime,
) -> Result<Vec<JoinHandle<()>>, RuntimeError> {
    if runtime.config().tunnel_listens.is_empty() {
        return Ok(Vec::new());
    }
    let server = runtime
        .tunnel_server()
        .ok_or(RuntimeError::TunnelNotInstalled)?;
    // Bind the complete set before spawning any task; on failure the already
    // bound listeners are dropped and the partial endpoint set is never live.
    let mut listeners = Vec::new();
    for cfg in &runtime.config().tunnel_listens {
        let listener = match runtime.diagnostic_endpoint(cfg) {
            Some(endpoint) => {
                let bound = server
                    .listen_registered(cfg, &endpoint)
                    .await
                    .map_err(|error| {
                        RuntimeError::Engine(std::io::Error::other(format!(
                            "binding registered {} listener: {error}",
                            cfg.scheme
                        )))
                    })?;
                Listener::Registered(bound.into_owned())
            }
            None => Listener::Ordinary(runtime.bind_tunnel(cfg).await?),
        };
        listeners.push(listener);
    }
    info!(
        count = listeners.len(),
        "configured tunnel sockets bound; forwarding still requires a signed role"
    );
    Ok(listeners
        .into_iter()
        .map(|listener| {
            let server = server.clone();
            tokio::spawn(async move {
                loop {
                    let result = match &listener {
                        Listener::Ordinary(listener) => server.accept(listener).await,
                        Listener::Registered(listener) => listener.accept_registered().await,
                    };
                    match result {
                        Ok(handle) => {
                            tokio::spawn(async move {
                                match handle.await {
                                    Ok(Ok(())) => {}
                                    Ok(Err(error)) => {
                                        warn!(error = %error, "tunnel connection handler failed");
                                    }
                                    Err(error) => {
                                        warn!(error = %error, "tunnel connection task ended abnormally");
                                    }
                                }
                            });
                        }
                        Err(error) => {
                            warn!(error = %error, "tunnel accept failed; backing off briefly");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            })
        })
        .collect())
}

/// Abort accept tasks and await each (bounded) so their listeners are
/// dropped before any re-listen bind.
pub(super) async fn stop_listeners(tasks: Vec<JoinHandle<()>>) {
    for mut task in tasks {
        task.abort();
        if tokio::time::timeout(STOP_TIMEOUT, &mut task).await.is_err() {
            warn!("tunnel accept task did not stop within bound; continuing");
        }
    }
}

/// Apply the rotation duty implied by an apply report: drop old
/// listeners and re-listen on rotation; reinstall via the factory
/// first when the installed server went stale.
pub(super) async fn refresh(
    runtime: &mut AgentRuntime,
    tasks: &mut Vec<JoinHandle<()>>,
    factory: &TunnelFactory,
    report: &RuntimeApplyReport,
) -> bool {
    if report.tunnel_rotated || report.tunnel_stale {
        stop_listeners(std::mem::take(tasks)).await;
    }
    ensure_listening(runtime, tasks, factory).await
}

/// Recover a post-startup bind failure without requiring another snapshot:
/// the periodic maintenance tick also calls this. A superseded generation
/// never keeps accepting while a new bind is pending.
pub(super) async fn ensure_listening(
    runtime: &mut AgentRuntime,
    tasks: &mut Vec<JoinHandle<()>>,
    factory: &TunnelFactory,
) -> bool {
    if runtime.config().tunnel_listens.is_empty() {
        return false;
    }
    if tasks.iter().any(JoinHandle::is_finished) {
        stop_listeners(std::mem::take(tasks)).await;
    }
    if !tasks.is_empty() {
        return true;
    }
    if runtime.tunnel_server().is_none()
        && runtime
            .install_tunnel_server_with_factory(factory.clone())
            .is_none()
    {
        warn!("tunnel server could not be created; will retry configured sockets");
        return false;
    }
    match spawn_listeners(runtime).await {
        Ok(started) => {
            *tasks = started;
            true
        }
        Err(error) => {
            warn!(%error, "configured tunnel sockets not serving; will retry");
            false
        }
    }
}

/// Store only ACK metadata (no route targets, transport credentials or snapshot) for
/// the latest still-current report. A subsequent generation supersedes this set.
#[derive(Default)]
pub(super) struct RecoveryReports {
    pending: Vec<RouteNodeStatusReport>,
}

impl RecoveryReports {
    pub(super) fn for_report(
        &mut self,
        report: &mut RuntimeApplyReport,
        listening: bool,
    ) -> Vec<RouteNodeStatusReport> {
        self.pending.clear();
        // Move the existing results straight to the wire cursor, retaining
        // only receiver failures that can transition to serving later.
        let mut statuses = std::mem::take(&mut report.statuses);
        if !listening {
            for status in &mut statuses {
                let assigned_receiver = Uuid::parse_str(&status.rule_id)
                    .ok()
                    .and_then(|id| report.generation.rules.get(&id))
                    .is_some_and(|rule| {
                        let Some(assignment) = rule.tunnel_assignment.as_ref() else {
                            return false;
                        };
                        if rule.tunnel_direction
                            == i32::from(relvo_proto::v1::TunnelDirection::Reverse)
                        {
                            assignment.role == i32::from(TunnelRole::Ingress)
                        } else {
                            matches!(
                                TunnelRole::try_from(assignment.role),
                                Ok(TunnelRole::Relay | TunnelRole::Egress)
                            )
                        }
                    });
                if assigned_receiver && status.sync_state == i32::from(SyncState::Applied) {
                    self.pending.push(status.clone());
                    status.actual_listen_port = 0;
                    status.sync_state = i32::from(SyncState::Failed);
                    status.error = Some(ErrorDetail {
                        code: "tunnel_listen_unavailable".into(),
                        message: "inbound tunnel listener is not serving; bind will be retried"
                            .into(),
                        ..Default::default()
                    });
                }
            }
        }
        statuses
    }

    pub(super) fn recovered(&mut self, stream: &crate::conn::status::Reports, now: i64) {
        stream.recovered(&mut self.pending, now);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use relvo_proto::v1::{RuleSpec, TunnelAssignment};

    use super::*;
    use crate::snapshot::{PersistRequest, Snapshot};

    #[test]
    fn unbound_receivers_report_failed_and_a_new_snapshot_supersedes_recovery() {
        let receiver = Uuid::from_u128(2);
        let ingress = Uuid::from_u128(1);
        let generation = Snapshot {
            cluster_epoch: "test".into(),
            config_version: 1,
            snapshot_hash: [0; 32],
            issued_at_unix: 1,
            rules: [
                (receiver, TunnelRole::Egress),
                (ingress, TunnelRole::Ingress),
            ]
            .into_iter()
            .map(|(id, role)| {
                (
                    id,
                    RuleSpec {
                        rule_id: id.to_string(),
                        tunnel_assignment: Some(TunnelAssignment {
                            role: role.into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )
            })
            .collect(),
            egress: BTreeMap::new(),
        };
        let mut report = RuntimeApplyReport {
            generation: Arc::new(generation),
            changed: true,
            statuses: [receiver, ingress]
                .into_iter()
                .map(|id| RouteNodeStatusReport {
                    rule_id: id.to_string(),
                    sync_state: SyncState::Applied.into(),
                    ..Default::default()
                })
                .collect(),
            persist_request: PersistRequest::None,
            tunnel_rotated: true,
            tunnel_stale: false,
            touched_rule_ids: std::collections::BTreeSet::new(),
        };
        let mut recovery = RecoveryReports::default();
        let statuses = recovery.for_report(&mut report.clone(), false);
        assert_eq!(statuses[0].sync_state, i32::from(SyncState::Failed));
        assert_eq!(
            statuses[0].error.as_ref().unwrap().code,
            "tunnel_listen_unavailable"
        );
        assert_eq!(statuses[1].sync_state, i32::from(SyncState::Applied));
        assert_eq!(recovery.pending, [report.statuses[0].clone()]);
        report.statuses.remove(0);
        assert_eq!(
            recovery.for_report(&mut report.clone(), true),
            report.statuses
        );
        assert_eq!(recovery.pending, [] as [RouteNodeStatusReport; 0]);
    }
}
