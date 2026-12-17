//! Verification, local prerequisites and replay recording before a download.

use std::path::PathBuf;

use relvo_crypto::Zeroizing;
use relvo_proto::v1::UpgradeTask;

use super::{
    HEALTHY_ACK_TIMEOUT, PackageFetcher, RestartHook, SelfTestRunner, Updater, UpdaterConfig,
    UpdaterError, ValidateError, WatchdogSpawner, WriteProbe, check_and_record_seen_task,
    decode_sha256_hex, embedded_release_pubkey, parse_release_pubkey, validate_task, watchdog,
};

pub(super) struct PreflightOk {
    pub trusted: Vec<String>,
    pub expected_sha: [u8; 32],
    pub config_path: PathBuf,
    pub current: PathBuf,
    pub dir: PathBuf,
    pub token: Option<Zeroizing<String>>,
}

impl<F: PackageFetcher, S: SelfTestRunner, W: WatchdogSpawner, H: RestartHook, P: WriteProbe>
    Updater<F, S, W, H, P>
{
    pub(super) fn preflight(
        &self,
        task: &UpgradeTask,
        now: i64,
    ) -> Result<PreflightOk, UpdaterError> {
        let trusted = self.config.normalized_origins()?;
        let release_key = parse_release_pubkey(self.config.release_pubkey.as_deref())?;
        // 1) Shape/window/platform/origin + Ed25519 BEFORE any network.
        validate_task(task, now, &trusted, &release_key).map_err(|e| match e {
            ValidateError::InvalidSignatureEncoding => UpdaterError::Signature,
            other => UpdaterError::Validate(other),
        })?;
        let expected_sha = decode_sha256_hex(&task.sha256_hex)?;
        // Preflight (before replay recording or download): the
        // staged self-test needs a real config path, and the binary
        // dir must be writable (loud sandbox failure, never chmod).
        let config_path = self
            .config
            .config_path
            .clone()
            .ok_or(UpdaterError::MissingConfigPath)?;
        let current = &self.config.current_binary;
        let dir = current
            .parent()
            .ok_or(UpdaterError::Io(std::io::ErrorKind::InvalidInput))?;
        if !self.write_probe.can_write_dir(dir) {
            tracing::error!(
                task_id = %task.task_id,
                "binary directory is read-only under the service sandbox"
            );
            return Err(UpdaterError::NotWritable);
        }
        // Fetch the credential once, only after validating release and origin.
        // Absence must never silently turn a signed request into an anonymous one.
        let token = if task.requires_panel_token {
            let value = (self.token_provider)()
                .filter(|token| !token.trim().is_empty())
                .ok_or(UpdaterError::MissingPanelToken)?;
            Some(value)
        } else {
            None
        };
        // Replay guard: persist the task id BEFORE download.
        // Duplicates and corrupt ledgers fail closed here.
        check_and_record_seen_task(&self.config.state_dir, &task.task_id)
            .map_err(UpdaterError::Validate)?;
        Ok(PreflightOk {
            trusted,
            expected_sha,
            config_path,
            current: current.clone(),
            dir: dir.to_path_buf(),
            token,
        })
    }
}

/// Production construction of [`UpdaterConfig`] from the agent
/// config + injected paths.
#[derive(Debug, Default)]
pub struct UpdaterModule;

impl UpdaterModule {
    /// Trusted origins derived from the enroll panel base URL
    /// origin (`AgentConfig.enroll.base_url`, already validated
    /// https at config load); absent/invalid = empty = fail closed
    /// at validation. The release pubkey comes from the compile-time
    /// `RELVO_RELEASE_PUBKEY` trust root (see
    /// [`embedded_release_pubkey`]); unset = fail closed.
    #[must_use]
    pub fn trusted_origins_from_agent_config(
        agent_config: &crate::config::AgentConfig,
    ) -> Vec<String> {
        agent_config
            .enroll
            .as_ref()
            .and_then(|enroll| {
                // Installed panels may live under a mount path. The trust
                // boundary is their HTTPS origin, including the effective port.
                crate::config::validate_https_origin(&enroll.base_url).ok()?;
                let url = reqwest::Url::parse(&enroll.base_url).ok()?;
                super::validate::normalized_origin(&url)
            })
            .into_iter()
            .collect()
    }

    /// Production-ish config from injected parts.
    #[must_use]
    pub fn config(
        node_id: impl Into<String>,
        agent_config: &crate::config::AgentConfig,
        current_binary: PathBuf,
        state_dir: PathBuf,
        config_path: Option<PathBuf>,
    ) -> UpdaterConfig {
        UpdaterConfig {
            node_id: node_id.into(),
            current_version: agent_config.version().to_owned(),
            release_pubkey: embedded_release_pubkey().filter(|pin| {
                let Ok(key) = parse_release_pubkey(Some(pin)) else {
                    return false;
                };
                let Some(panel) = agent_config.panel_public_key_hex.as_deref() else {
                    return true;
                };
                relvo_crypto::ed25519::public_key_from_hex(panel)
                    .is_ok_and(|identity| identity != key)
            }),
            trusted_origins: Self::trusted_origins_from_agent_config(agent_config),
            current_binary,
            state_dir,
            config_path,
            healthy_ack_timeout: HEALTHY_ACK_TIMEOUT,
            ack_poll_interval: watchdog::ACK_POLL_INTERVAL,
        }
    }
}
