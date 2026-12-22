//! Supervisor envelope/event handlers (extracted from
//! `supervisor.rs` for the per-file line cap, mirroring
//! `cert.rs`/`diag.rs`/`tunnel.rs`): the `State` methods driven
//! from the `run` loop's bridge-event dispatch — connection-state
//! changes, envelope apply/ACK/CRL/diag dispatch, the upgrade-task
//! dispatch with its production updater assembly, and endpoints
//! persistence.

use std::path::Path;
use std::sync::Arc;

use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{ControlEnvelope, QuotaBudgetState};
use tracing::{error, info, warn};

use crate::conn::{now_unix, reply_envelope};
use crate::service::render::ServiceSpec;
use crate::service::{
    InitProbe, PathSet, ProcPrivilegeProbe, ProdCommandRunner, ProdInitProbe, ServiceManager,
};
use crate::updater::{
    CommandSelfTestRunner, CreateRemoveWriteProbe, ReqwestFetcher, RestartHook, SelfReexecSpawner,
    Updater, UpdaterModule,
};

use super::State;
use super::{diag, tunnel};

pub(super) fn parse_panel_key_hex(hex_text: &str) -> Option<VerifyingKey> {
    if hex_text.len() != 64 {
        return None;
    }
    let bytes = crate::proxy_dial::hex_decode_lower(hex_text).ok()?;
    let array: [u8; 32] = bytes.as_slice().try_into().ok()?;
    VerifyingKey::from_bytes(&array).ok()
}

/// Production updater instantiation used by the supervisor
/// `UpgradeTask` arm.
type ProdUpdater = Updater<
    ReqwestFetcher,
    CommandSelfTestRunner,
    SelfReexecSpawner,
    SupervisorRestartHook,
    CreateRemoveWriteProbe,
>;

/// Restart hook for the supervisor updater/watchdog rollback:
/// `ServiceManager::restart` over the production seams (euid gate
/// inside the manager), mirroring the binary's watchdog hook.
#[derive(Clone, Copy, Debug)]
struct SupervisorRestartHook;

impl RestartHook for SupervisorRestartHook {
    fn restart(&self) -> Result<(), String> {
        let init = ProdInitProbe
            .detect()
            .ok_or_else(|| "init system not detected".to_owned())?;
        let manager = ServiceManager::new(
            ProdCommandRunner,
            ProcPrivilegeProbe,
            ProdInitProbe,
            PathSet::for_init(Path::new("/"), init),
        );
        manager
            .restart(&ServiceSpec::agent())
            .map_err(|e| e.to_string())
    }
}

impl State {
    pub(super) async fn on_connection_state(&mut self, connected: bool) {
        let now = now_unix();
        self.link.set_connected(connected, now);
        if !connected && let Err(error) = self.runtime.wal().reset_feedback() {
            error!(%error, "failed to clear traffic feedback");
        }
        if connected {
            self.offline_cap_warned = false;
            #[cfg(target_os = "linux")]
            crate::service::cli::upgrade::authorized::report_on_reconnect(
                self.late_sink.clone(),
                self.identity.node_id_string(),
            );
            let adopted = *self
                .adopted_key
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(key) = adopted {
                self.runtime.set_panel_verify_key(key);
            }
            // Resume must report the verifier's CURRENT CRL version
            // on (re)connect: seeded at boot, advanced by wire CRLs
            // the connection loop applies itself (never forwarded
            // here), so the cell is refreshed from the source.
            self.resume
                .note_crl_version(self.runtime.crl_verifier().current_version());
            match self.runtime.resend_pending().await {
                Ok(0) => {}
                Ok(count) => {
                    info!(count, "queued pending traffic WAL batches on (re)connect");
                }
                Err(error) => {
                    error!(error = %error, "resend_pending failed on (re)connect");
                }
            }
        } else {
            self.cert_inflight = None;
            self.rotation_request = None;
            // Force-flush on link loss: counters land in the WAL as
            // pending batches (offline flush never marks sent), ready
            // for resend_pending on the next reconnect.
            match self.runtime.flush_traffic(now, true).await {
                Ok(outcome) => {
                    info!(
                        seq_id = ?outcome.report_seq_id,
                        deferred = outcome.deferred,
                        "offline flush persisted traffic WAL"
                    );
                }
                Err(error) => {
                    error!(error = %error, "offline flush on link loss failed");
                }
            }
        }
    }

    pub(super) async fn on_sync(&mut self, ticket: u64, envelope: &ControlEnvelope) {
        // An overdue node can reconnect shortly before its certificate
        // expires. Check on authenticated sync as well as once a minute.
        self.on_cert_tick();
        let now = now_unix();
        let node = self.runtime.config().node_id;
        let reports = self.reports.clone();
        let verified = |snapshot: &crate::snapshot::Snapshot| {
            reports.verified(ticket, envelope, snapshot, node, now);
        };
        let started = std::time::Instant::now();
        let applied = match envelope.payload.as_ref() {
            Some(Payload::UpToDate(reply)) => {
                if let Some(epoch) = self.reports.session_epoch(ticket)
                    && let Some((generation, statuses)) =
                        self.runtime.resume_statuses(&epoch, reply, now)
                {
                    self.report_routes(ticket, envelope, &generation, statuses);
                    info!(
                        config_version = generation.config_version,
                        "unchanged configuration confirmed by UpToDate"
                    );
                    self.poll_rotation_on_sync();
                }
                return;
            }
            Some(Payload::FullSnapshot(full)) => {
                self.runtime.apply_full_reporting(full, now, verified).await
            }
            Some(Payload::SignedDeltaBatch(batch)) => {
                self.runtime
                    .apply_delta_reporting(batch, now, verified)
                    .await
            }
            _ => return,
        };
        let mut publication = match applied {
            Ok(report) => report,
            Err(error) => {
                error!(%error, "snapshot or delta apply failed; not acknowledging");
                return;
            }
        };
        let report = &mut publication.report;
        tunnel::refresh(
            &mut self.runtime,
            &mut self.tunnel_tasks,
            &self.tunnel_factory,
            report,
        )
        .await;
        if let Some(delta) = publication.delta.take() {
            let installed = self.runtime.tunnel_installed(&report.generation);
            let (changed, retained) = self.tunnel_recovery.for_delta(
                &report.generation,
                delta,
                &report.touched_rule_ids,
                |scheme| {
                    installed
                        && tunnel::serving(
                            &self.tunnel_tasks,
                            &self.runtime.config().tunnel_listens,
                            scheme,
                        )
                },
            );
            self.reports.complete_delta(ticket, changed, retained);
            // The socket may have been woken on our own worker. Give it a
            // turn before the outgoing counters are scanned. The supervisor
            // still awaits the entire handover before accepting another view.
            tokio::task::yield_now().await;
        } else {
            self.report_routes(
                ticket,
                envelope,
                &report.generation,
                std::mem::take(&mut report.statuses),
            );
        }
        tracing::debug!(
            config_version = report.generation.config_version,
            elapsed_us = started.elapsed().as_micros(),
            delta = matches!(
                envelope.payload.as_ref(),
                Some(Payload::SignedDeltaBatch(_))
            ),
            "route reports queued after reconciliation"
        );
        let report = publication.finish(&self.runtime).await;
        self.resume.note_snapshot(&report.generation);
        self.poll_rotation_on_sync();
    }

    fn report_routes(
        &mut self,
        ticket: u64,
        request: &ControlEnvelope,
        generation: &crate::snapshot::Snapshot,
        statuses: Vec<relvo_proto::v1::RouteNodeStatusReport>,
    ) {
        let installed = self.runtime.tunnel_installed(generation);
        let statuses = self
            .tunnel_recovery
            .for_report(generation, statuses, |scheme| {
                installed
                    && tunnel::serving(
                        &self.tunnel_tasks,
                        &self.runtime.config().tunnel_listens,
                        scheme,
                    )
            });
        self.reports.complete(ticket, request, statuses);
    }

    #[allow(clippy::too_many_lines, reason = "single flat payload dispatch")]
    pub(super) async fn on_envelope(&mut self, envelope: &ControlEnvelope) {
        let now = now_unix();
        let Some(payload) = envelope.payload.as_ref() else {
            warn!("control envelope without payload dropped");
            return;
        };
        match payload {
            Payload::TrafficBatchAck(ack) => {
                match self.runtime.on_traffic_reply(ack, &envelope.reply_to) {
                    Ok(true) => {
                        if let Err(error) = self.runtime.retry_pending().await {
                            error!(%error, "traffic replay after ACK failed");
                        }
                    }
                    Ok(false) => {}
                    Err(error) => error!(%error, "traffic batch ack failed"),
                }
            }
            Payload::QuotaBudgetHint(hint) => {
                let outcome = self.runtime.on_quota_hint(hint);
                if outcome.accepted {
                    let pressing = outcome.budget_state != i32::from(QuotaBudgetState::Unspecified)
                        && outcome.budget_state != i32::from(QuotaBudgetState::Ok);
                    if pressing && let Err(error) = self.runtime.flush_traffic(now, false).await {
                        error!(error = %error, "early flush after quota hint failed");
                    }
                }
            }
            Payload::CaRotation(change) => self.on_rotation(&envelope.reply_to, change),
            Payload::CertRenewResponse(resp) => {
                if self.cert_inflight.as_deref() == Some(envelope.reply_to.as_str()) {
                    self.on_cert_renew_response(resp, now);
                } else {
                    warn!("ignoring certificate response without a matching renewal request");
                }
            }
            Payload::UpgradeTask(task) => {
                self.dispatch_upgrade_task(envelope, task);
            }
            Payload::DiagTaskRequest(req) => {
                diag::dispatch_echo(&self.runtime, &self.diag_sink, envelope, req);
            }
            Payload::DiagThroughputCommand(command) => {
                let listening = command.permit.as_ref().is_some_and(|p| {
                    tunnel::serving(
                        &self.tunnel_tasks,
                        &self.runtime.config().tunnel_listens,
                        &p.scheme,
                    )
                });
                self.runtime
                    .handle_probe(&self.diag_sink, envelope, command, listening);
            }
            Payload::ReachabilityProbeRequest(req) => {
                diag::dispatch_reachability(&self.runtime, &self.diag_sink, envelope, req);
            }
            Payload::RingLogRequest(req) => {
                diag::dispatch_ring_log(&self.runtime, &self.diag_sink, envelope, req);
            }
            Payload::ErrorDetail(detail) => {
                warn!(code = %detail.code, message = %detail.message, "panel error detail received");
                if self.cert_inflight.as_deref() == Some(envelope.reply_to.as_str()) {
                    self.cert_inflight = None;
                    self.cert_retry_after = now.saturating_add(3600);
                }
            }
            Payload::Heartbeat(_) => {}
            other => {
                tracing::debug!(
                    kind = crate::conn::payload_kind(other),
                    "unhandled control payload ignored"
                );
            }
        }
    }

    /// `UpgradeTask` → spawn the production updater. Validation
    /// (shape/TTL/replay/signature/origin), download, staged
    /// `--self-test --config`, watchdog-gated commit/restart/health
    /// all live in `Updater::run`; status reports ride the
    /// late-bound sink correlated to this request envelope.
    fn dispatch_upgrade_task(
        &self,
        envelope: &ControlEnvelope,
        task: &relvo_proto::v1::UpgradeTask,
    ) {
        let updater = match self.build_updater(envelope) {
            Ok(updater) => updater,
            Err(message) => {
                error!(
                    task_id = %task.task_id,
                    message,
                    "upgrade updater could not be assembled; task rejected"
                );
                self.late_sink.send(reply_envelope(
                    envelope,
                    Payload::UpgradeStatusReport(relvo_proto::v1::UpgradeStatusReport {
                        task_id: task.task_id.clone(),
                        node_id: self.identity.node_id_string(),
                        success: false,
                        message: "upgrade failed".into(),
                        reported_at_unix: now_unix(),
                        stage_state: relvo_proto::v1::UpgradeStage::Failed as i32,
                        ..Default::default()
                    }),
                    now_unix(),
                ));
                return;
            }
        };
        let task = task.clone();
        tokio::spawn(async move {
            #[cfg(target_os = "linux")]
            if crate::service::cli::upgrade::authorized::managed(&updater.config.current_binary) {
                if let Err(error) = crate::service::cli::upgrade::authorized::deliver(
                    &updater.config,
                    &updater.fetcher,
                    &task,
                )
                .await
                {
                    error!(task_id = %task.task_id, %error, "signed upgrade handoff rejected");
                    (updater.sink)(&relvo_proto::v1::UpgradeStatusReport {
                        task_id: task.task_id,
                        node_id: updater.config.node_id.clone(),
                        reported_at_unix: now_unix(),
                        stage_state: relvo_proto::v1::UpgradeStage::Failed as i32,
                        ..Default::default()
                    });
                }
                return;
            }
            match updater.run(&task).await {
                Ok(outcome) => {
                    info!(
                        task_id = %outcome.task_id,
                        active_version = %outcome.active_version,
                        "upgrade task succeeded (watchdog ack received)"
                    );
                }
                Err(error) => {
                    error!(
                        task_id = %task.task_id,
                        error = %error,
                        "upgrade task failed"
                    );
                }
            }
        });
    }

    fn build_updater(&self, envelope: &ControlEnvelope) -> Result<ProdUpdater, &'static str> {
        let current_binary = std::env::current_exe().map_err(|_| "current exe unavailable")?;
        let state_dir = self.agent_config.identity.state_dir_path(Path::new("."));
        let config = UpdaterModule::config(
            self.identity.node_id_string(),
            &self.agent_config,
            current_binary,
            state_dir,
            self.config_path.clone(),
        );
        let base = &self
            .agent_config
            .enroll
            .as_ref()
            .ok_or("missing enrolled panel")?
            .base_url;
        let fetcher = ReqwestFetcher::for_panel(base, self.identity.clone())
            .map_err(|_| "package fetcher unavailable")?;
        let init = ProdInitProbe
            .detect()
            .ok_or("init system not detected for watchdog spawner")?;
        let late_sink = self.late_sink.clone();
        let request = envelope.clone();
        let sink: crate::updater::StatusSink = Arc::new(move |report| {
            late_sink.send(reply_envelope(
                &request,
                Payload::UpgradeStatusReport(report.clone()),
                now_unix(),
            ));
        });
        Ok(Updater {
            config,
            fetcher,
            self_test: CommandSelfTestRunner::default(),
            watchdog: SelfReexecSpawner::new(init)
                .requiring_snapshot(self.runtime.current_snapshot().is_some()),
            restart_hook: SupervisorRestartHook,
            write_probe: CreateRemoveWriteProbe,
            sink,
            // No upgrade credential is provisioned. The updater rejects
            // token-required tasks before download or replay recording.
            // Never reuse a one-time enrollment credential.
            token_provider: Arc::new(|| None),
            now_unix: Arc::new(now_unix),
            commit_rename: Arc::new(|from, to| std::fs::rename(from, to)),
        })
    }

    pub(super) async fn on_endpoints_updated(&self, endpoints: &[String]) {
        info!(
            count = endpoints.len(),
            "verified endpoints update applied by connection loop; persisting"
        );
        let text = if endpoints.is_empty() {
            String::new()
        } else {
            format!("{}\n", endpoints.join("\n"))
        };
        let path = self.endpoints_path.clone();
        match tokio::task::spawn_blocking(move || {
            crate::enroll::persist::write_secret_file(&path, text.as_bytes())
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => warn!(%error, "could not persist rotated endpoints"),
            Err(error) => warn!(%error, "rotated endpoint writer task failed"),
        }
    }
}
