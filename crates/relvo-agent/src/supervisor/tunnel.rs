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

mod delta;

use std::time::Duration;

use relvo_proto::v1::{ErrorDetail, RouteNodeStatusReport, SyncState, TunnelRole};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

use crate::runtime::{AgentRuntime, RuntimeApplyReport, RuntimeError, TunnelFactory};
use crate::snapshot::Snapshot;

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
    pub(super) fn listener_recovery_due(&self) -> bool {
        !self.tunnel_recovery.pending.is_empty()
            || self.tunnel_tasks.len() < self.runtime.config().tunnel_listens.len()
            || self.tunnel_tasks.values().any(JoinHandle::is_finished)
    }

    pub(super) async fn recover_listeners(&mut self) {
        ensure_listening(
            &mut self.runtime,
            &mut self.tunnel_tasks,
            &self.tunnel_factory,
        )
        .await;
        if self.link.is_connected()
            && !self.tunnel_recovery.pending.is_empty()
            && let Some(generation) = self.runtime.current_snapshot()
            && self.runtime.tunnel_installed(&generation)
        {
            let mut ready = self
                .tunnel_recovery
                .pending
                .extract_if(.., |status| {
                    receiver_ready(&generation, status, None, |scheme| {
                        serving(
                            &self.tunnel_tasks,
                            &self.runtime.config().tunnel_listens,
                            scheme,
                        )
                    })
                })
                .collect();
            self.reports.recovered(&mut ready, crate::conn::now_unix());
        }
    }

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

/// Keyed by operator config position. Pending extensions must not block or
/// cause a rebind of an independent listener that's already serving.
pub(super) type Tasks = std::collections::HashMap<usize, JoinHandle<()>>;

pub(super) fn serving(tasks: &Tasks, configs: &[relvo_core::ListenerConfig], scheme: &str) -> bool {
    let mut found = false;
    for (index, _) in configs
        .iter()
        .enumerate()
        .filter(|(_, cfg)| cfg.scheme == scheme)
    {
        if tasks.get(&index).is_none_or(JoinHandle::is_finished) {
            return false;
        }
        found = true;
    }
    found
}

/// Bind the ready subset and spawn one accept loop each.
pub(super) async fn spawn_listeners(
    runtime: &AgentRuntime,
    running: &Tasks,
) -> Result<Tasks, RuntimeError> {
    if runtime.config().tunnel_listens.is_empty() {
        return Ok(Tasks::new());
    }
    let server = runtime
        .tunnel_server()
        .ok_or(RuntimeError::TunnelNotInstalled)?;
    // Bind the ready set before spawning any task. A failed batch leaves
    // existing listeners alone and drops newly acquired sockets.
    let mut listeners = Vec::new();
    for (index, cfg) in runtime.config().tunnel_listens.iter().enumerate() {
        if running.contains_key(&index) || server.listener_pending(&cfg.scheme).await {
            continue;
        }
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
        listeners.push((index, listener));
    }
    if !listeners.is_empty() {
        info!(
            count = listeners.len(),
            "configured tunnel sockets bound; forwarding still requires a signed role"
        );
    }
    Ok(listeners
        .into_iter()
        .map(|(index, listener)| {
            let server = server.clone();
            let task = tokio::spawn(async move {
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
            });
            (index, task)
        })
        .collect())
}

/// Abort accept tasks and await each (bounded) so their listeners are
/// dropped before any re-listen bind.
pub(super) async fn stop_listeners(tasks: Tasks) {
    for mut task in tasks.into_values() {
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
    tasks: &mut Tasks,
    factory: &TunnelFactory,
    report: &RuntimeApplyReport,
) {
    if report.tunnel_rotated || report.tunnel_stale {
        stop_listeners(std::mem::take(tasks)).await;
    }
    ensure_listening(runtime, tasks, factory).await;
}

/// Recover a post-startup bind failure without requiring another snapshot:
/// the periodic maintenance tick also calls this. A superseded generation
/// never keeps accepting while a new bind is pending.
pub(super) async fn ensure_listening(
    runtime: &mut AgentRuntime,
    tasks: &mut Tasks,
    factory: &TunnelFactory,
) -> bool {
    if runtime.config().tunnel_listens.is_empty() {
        return false;
    }
    if tasks.values().any(JoinHandle::is_finished) {
        stop_listeners(std::mem::take(tasks)).await;
    }
    if tasks.len() == runtime.config().tunnel_listens.len() {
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
    match spawn_listeners(runtime, tasks).await {
        Ok(started) => {
            tasks.extend(started);
            tasks.len() == runtime.config().tunnel_listens.len()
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

/// Ingress and direct rules have no receive socket. Only the local
/// receiving edge needs to be bound, independent of other transports.
fn receiver_ready(
    generation: &Snapshot,
    status: &RouteNodeStatusReport,
    ordered_rule: Option<(&Uuid, &relvo_proto::v1::RuleSpec)>,
    serving: impl Fn(&str) -> bool,
) -> bool {
    let Ok(id) = Uuid::parse_str(&status.rule_id) else {
        return false;
    };
    receiver_id_ready(generation, id, status.version, ordered_rule, serving)
}

fn receiver_id_ready(
    generation: &Snapshot,
    id: Uuid,
    version: u64,
    ordered_rule: Option<(&Uuid, &relvo_proto::v1::RuleSpec)>,
    serving: impl Fn(&str) -> bool,
) -> bool {
    let Some(rule) = ordered_rule
        .filter(|(key, _)| **key == id)
        .map(|(_, rule)| rule)
        .or_else(|| generation.rules.get(&id))
        .filter(|r| r.version == version)
    else {
        return false;
    };
    let Some(assignment) = rule.tunnel_assignment.as_ref() else {
        return true;
    };
    if rule.tunnel_direction == i32::from(relvo_proto::v1::TunnelDirection::Reverse) {
        return assignment.role != i32::from(TunnelRole::Ingress) || serving("tls");
    }
    !matches!(
        TunnelRole::try_from(assignment.role),
        Ok(TunnelRole::Relay | TunnelRole::Egress)
    ) || rule.hops.first().is_some_and(|hop| serving(&hop.scheme))
}

impl RecoveryReports {
    pub(super) fn for_report(
        &mut self,
        generation: &Snapshot,
        mut statuses: Vec<RouteNodeStatusReport>,
        serving: impl Fn(&str) -> bool,
    ) -> Vec<RouteNodeStatusReport> {
        self.pending.clear();
        // Fresh outcomes follow the signed map's order. Recovery subsets and
        // reordered reports still require an exact UUID and version match.
        let mut rules = generation.rules.iter();
        for status in &mut statuses {
            let ordered_rule = rules.next();
            if status.sync_state == i32::from(SyncState::Applied)
                && !receiver_ready(generation, status, ordered_rule, &serving)
            {
                self.pending.push(status.clone());
                unavailable(status);
            }
        }
        statuses
    }
}

fn unavailable(status: &mut RouteNodeStatusReport) {
    status.actual_listen_port = 0;
    status.sync_state = i32::from(SyncState::Failed);
    status.error = Some(ErrorDetail {
        code: "tunnel_listen_unavailable".into(),
        message: "inbound tunnel listener is not serving; bind will be retried".into(),
        ..Default::default()
    });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use relvo_proto::v1::{RuleSpec, TunnelAssignment};

    use super::*;
    use crate::snapshot::PersistRequest;

    #[tokio::test]
    async fn pending_listener_does_not_hide_a_bound_native_listener() {
        let configs = ["tls", "fixture_stream"].map(|scheme| relvo_core::ListenerConfig {
            scheme: scheme.into(),
            listen_addr: "127.0.0.1:443".parse().unwrap(),
            tls_server_name: None,
            pro_extensions: std::collections::HashMap::new(),
        });
        let mut tasks = Tasks::new();
        tasks.insert(0, tokio::spawn(std::future::pending()));
        assert!(serving(&tasks, &configs, "tls"));
        assert!(!serving(&tasks, &configs, "fixture_stream"));
        tasks.insert(1, tokio::spawn(std::future::pending()));
        assert!(serving(&tasks, &configs, "fixture_stream"));
        stop_listeners(tasks).await;
    }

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
                        hops: vec![relvo_proto::v1::HopSpec {
                            scheme: "tls".into(),
                            ..Default::default()
                        }],
                        tunnel_assignment: Some(TunnelAssignment {
                            role: role.into(),
                            hop_index: (role == TunnelRole::Egress).then_some(0),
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
        let native = recovery.for_report(&report.generation, report.statuses.clone(), |scheme| {
            scheme == "tls"
        });
        assert_eq!(native, report.statuses);
        assert_eq!(recovery.pending, [] as [RouteNodeStatusReport; 0]);
        let statuses = recovery.for_report(&report.generation, report.statuses.clone(), |_| false);
        assert_eq!(statuses[0].sync_state, i32::from(SyncState::Failed));
        assert_eq!(
            statuses[0].error.as_ref().unwrap().code,
            "tunnel_listen_unavailable"
        );
        assert_eq!(statuses[1].sync_state, i32::from(SyncState::Applied));
        assert_eq!(recovery.pending, [report.statuses[0].clone()]);
        let mut ordered = report.statuses.clone();
        ordered.reverse();
        let matched = recovery.for_report(&report.generation, ordered.clone(), |_| false);
        assert_eq!(matched[0], ordered[0]);
        assert_eq!(matched[1], statuses[0]);
        ordered[0].version += 1;
        let stale = recovery.for_report(&report.generation, ordered, |_| true);
        assert_eq!(stale[0].sync_state, i32::from(SyncState::Failed));
        assert_eq!(stale[1], report.statuses[0]);
        report.statuses.remove(0);
        assert_eq!(
            recovery.for_report(&report.generation, report.statuses.clone(), |_| false),
            report.statuses
        );
        assert_eq!(recovery.pending, [] as [RouteNodeStatusReport; 0]);
    }
}
