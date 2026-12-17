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
        self.apply_grace_state(connected, now);
        if connected {
            if !self.tunnel_tasks.is_empty()
                && self.tunnel_tasks.iter().all(|task| !task.is_finished())
            {
                self.tunnel_recovery.recovered(&self.reports, now);
            }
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

    async fn ack_report(
        &mut self,
        mut report: crate::runtime::RuntimeApplyReport,
        request: &ControlEnvelope,
    ) {
        let listening = tunnel::refresh(
            &mut self.runtime,
            &mut self.tunnel_tasks,
            &self.tunnel_factory,
            &report,
        )
        .await;
        let statuses = self.tunnel_recovery.for_report(&mut report, listening);
        self.reports.replace(request, statuses);
        self.resume.note_snapshot(&report.generation);
    }

    #[allow(clippy::too_many_lines, reason = "single flat payload dispatch")]
    pub(super) async fn on_envelope(&mut self, envelope: &ControlEnvelope) {
        let now = now_unix();
        let Some(payload) = envelope.payload.as_ref() else {
            warn!("control envelope without payload dropped");
            return;
        };
        match payload {
            Payload::FullSnapshot(full) => {
                match self.runtime.apply_full_snapshot(full, now).await {
                    Ok(report) => self.ack_report(report, envelope).await,
                    Err(error) => {
                        error!(error = %error, kind = "full_snapshot", "snapshot apply failed; not acknowledging");
                    }
                }
            }
            Payload::SignedDeltaBatch(batch) => {
                match self.runtime.apply_delta_batch(batch, now).await {
                    Ok(report) => self.ack_report(report, envelope).await,
                    Err(error) => {
                        error!(error = %error, kind = "signed_delta_batch", "delta apply failed; not acknowledging");
                    }
                }
            }
            Payload::TrafficBatchAck(ack) => match self.runtime.on_traffic_ack(ack) {
                Ok(true) => {
                    if let Err(error) = self.runtime.retry_pending().await {
                        error!(%error, "traffic replay after ACK failed");
                    }
                }
                Ok(false) => {}
                Err(error) => error!(%error, "traffic batch ack failed"),
            },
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
            Payload::CertRenewResponse(resp) => self.on_cert_renew_response(resp, now),
            Payload::UpgradeTask(task) => {
                self.dispatch_upgrade_task(envelope, task);
            }
            Payload::DiagTaskRequest(req) => {
                diag::dispatch_echo(&self.runtime, &self.diag_sink, envelope, req);
            }
            Payload::DiagThroughputCommand(command) => {
                let listening = !self.tunnel_tasks.is_empty()
                    && self.tunnel_tasks.iter().all(|t| !t.is_finished());
                self.runtime
                    .handle_probe(&self.diag_sink, envelope, command, listening);
            }
            Payload::ReachabilityProbeRequest(req) => {
                diag::dispatch_reachability(&self.runtime, &self.diag_sink, envelope, req);
            }
            Payload::RingLogRequest(req) => {
                diag::dispatch_ring_log(&self.runtime, &self.diag_sink, envelope, req);
            }
            Payload::UpToDate(_) => {
                tracing::debug!("panel answered up-to-date (304) for local resume state");
            }
            Payload::ErrorDetail(detail) => {
                warn!(code = %detail.code, message = %detail.message, "panel error detail received");
                self.cert_inflight = false;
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
        let fetcher = ReqwestFetcher::production().map_err(|_| "package fetcher unavailable")?;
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
