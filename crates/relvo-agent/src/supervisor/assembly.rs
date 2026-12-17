//! Prepare the initial and rotated tunnel registries, the control link's
//! resume state, and the supervisor's signal watcher.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use relvo_proto::v1::ControlEnvelope;
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use tracing::warn;

use crate::config::AgentConfig;
use crate::conn::{ConnError, ControlSender, ResumeState, ResumeStateProvider};
use crate::enroll::EnrolledIdentity;
use crate::runtime::{RuntimeError, TunnelFactory};
use crate::snapshot::Snapshot;

/// Typed supervisor assembly/loop failure. Display carries only
/// coarse classifications — never config contents or secret material.
#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    #[error("panel public key is required in agent config (panel_public_key_hex)")]
    MissingPanelKey,
    #[error("invalid supervisor configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("control connection failed: {0}")]
    Conn(#[from] ConnError),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Everything [`super::run`] needs. The caller (binary `main`, or the Pro
/// agent in a later wave) builds transports, the pipe pool, and the
/// tunnel factory from the enrolled identity; the supervisor owns
/// all runtime/conn wiring from there.
pub struct SupervisorConfig {
    pub agent_config: AgentConfig,
    pub identity: Arc<EnrolledIdentity>,
    pub transports: Arc<TransportRegistry>,
    pub pipes: Arc<PipePool>,
    pub tunnel_factory: TunnelFactory,
    /// Agent config file path for the staged-binary
    /// `--self-test --config` preflight + watchdog health probe.
    /// `None` makes every upgrade task fail closed before download.
    pub config_path: Option<PathBuf>,
    /// `required_extensions` keys this build understands (e.g. Pro
    /// extension names); widened into the runtime's snapshot-verify
    /// set. Empty (community) rejects any snapshot requiring one.
    pub known_extensions: Vec<String>,
    /// Selector factory consulted for every handler the runtime's
    /// `RuleManager` mints (e.g. a Pro balancer). `None` = the static
    /// `RouteDecision` serves as its own selector (current behavior).
    pub selector_factory: Option<Arc<relvo_core::engine::SelectorFactory>>,
    /// The ONE shared CRL verifier: the runtime, the control
    /// dialer's `MtlsPeerPolicy`, every tunnel-factory policy, and
    /// the wire-CRL apply target all observe this exact `Arc`
    /// (built by the binary's `main` from the config panel key).
    /// A second verifier would silently never see applied CRLs.
    pub crl_verifier: Arc<relvo_crypto::crl::CrlVerifier>,
}

impl std::fmt::Debug for SupervisorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupervisorConfig")
            .field("node_id", &self.identity.node_id)
            .finish_non_exhaustive()
    }
}

/// Outbound sink bound late: the runtime is constructed with this
/// sink before the connection loop exists, so envelopes emitted
/// before [`Self::set`] are dropped with a loud warning and counted
/// (never queued unboundedly, never panicking the runtime task).
#[derive(Debug, Default)]
pub struct LateBoundSink {
    sender: Mutex<Option<ControlSender>>,
    dropped: AtomicU64,
}

impl LateBoundSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind the live control sender (called once the loop is built).
    pub fn set(&self, sender: ControlSender) {
        *self
            .sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sender);
    }

    #[must_use]
    pub fn is_set(&self) -> bool {
        self.sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Envelopes dropped before [`Self::set`] (observability/test seam).
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Forward one envelope to the bound sender, or drop-count it.
    pub fn send(&self, envelope: ControlEnvelope) {
        self.try_send(envelope);
    }

    pub(super) fn try_send(&self, envelope: ControlEnvelope) -> bool {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(sender) = sender {
            match sender.try_send(envelope) {
                Ok(queued) => queued,
                Err(error) => {
                    warn!(error = %error, "control sink could not queue envelope");
                    false
                }
            }
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            warn!("control sink not bound yet; dropping outbound envelope");
            false
        }
    }
}

/// Shared resume cell (see module doc for why this exists instead of
/// handing the loop a lock on the runtime itself).
pub(super) struct ResumeCell {
    state: Mutex<ResumeState>,
}

impl ResumeCell {
    pub(super) fn new(state: ResumeState) -> Self {
        Self {
            state: Mutex::new(state),
        }
    }

    pub(super) fn snapshot_state(&self) -> ResumeState {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn note_snapshot(&self, generation: &Snapshot) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.cluster_epoch.clone_from(&generation.cluster_epoch);
        state.config_version = generation.config_version;
        state
            .snapshot_hash
            .clone_from(&generation.snapshot_hash.to_vec());
    }

    pub(super) fn note_crl_version(&self, version: u64) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .crl_version = version;
    }

    pub(super) fn cluster_epoch(&self) -> String {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cluster_epoch
            .clone()
    }
}

/// `ResumeStateProvider` backed by the supervisor-owned cell.
pub(super) struct CellResumeProvider {
    pub(super) cell: Arc<ResumeCell>,
    pub(super) crl_verifier: Arc<relvo_crypto::crl::CrlVerifier>,
}

impl ResumeStateProvider for CellResumeProvider {
    fn resume_state(&self) -> ResumeState {
        let mut state = self.cell.snapshot_state();
        // Read-time overlay: the conn loop builds ResumeCheck right
        // after AuthResult without syncing against bridge processing,
        // so a queued connection-state refresh could lag. The
        // verifier version is monotonic — overlay the max so the
        // report never understates the installed CRL (worst case
        // was a redundant panel resend; never a revocation bypass).
        state.crl_version = state.crl_version.max(self.crl_verifier.current_version());
        state
    }
}

/// Keep the same registry policy on startup and rotation.
pub(super) fn prepare_registry(registry: &TransportRegistry) -> TransportRegistry {
    let mut prepared = registry.clone();
    prepared.remove("raw");
    prepared
}

pub(super) fn wrap_tunnel_factory(factory: TunnelFactory) -> TunnelFactory {
    Arc::new(move || {
        let (registry, dns) = factory()?;
        Some((prepare_registry(&registry), dns))
    })
}

/// Spawn the SIGINT/SIGTERM watcher feeding `tx` (shared with the
/// loop's `watch::Receiver`; a lost wakeup is impossible because the
/// flag stays set once the first signal lands).
pub(super) fn spawn_signal_watcher(tx: tokio::sync::watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
            match term {
                Ok(mut term) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = term.recv() => {}
                    }
                }
                Err(error) => {
                    warn!(error = %error, "could not install SIGTERM watcher; SIGINT only");
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx.send(true);
    });
}

pub(super) async fn wait_signal(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}
