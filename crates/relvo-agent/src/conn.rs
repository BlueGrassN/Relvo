//! The WSS control loop handles endpoint failover, challenge authentication,
//! `ResumeCheck` 304 responses, reconnects with jitter, and signed endpoint
//! rotation.
//!
//! # Runtime and diagnostic integration
//!
//! - **Outbound:** clone [`ControlSender`] from [`ControlLink`]
//!   (or adapt it with [`diag_sink`] for the diag jobs' synchronous
//!   `Fn(ControlEnvelope)` sink). Every producer builds envelopes
//!   with [`make_envelope`] / [`reply_envelope`] so `msg_id`,
//!   `sent_at_unix`, `correlation_id`, and `reply_to` are always
//!   populated as specified in `docs/protocol.md` §4.1.2.
//! - **Inbound:** implement [`ControlHandler`]. The loop consumes
//!   `Challenge`/`AuthResponse`/`AuthResult`/`ResumeCheck`/
//!   `UpToDate` framing. It verifies `EndpointsUpdate` for trust-anchor
//!   rotation (§4.1.8) and applies `CrlUpdate` through the installed
//!   [`crl_apply::CrlApplyTarget`]. It forwards all other payloads verbatim,
//!   including `SignedDeltaBatch`, `FullSnapshot`, `QuotaBudgetHint`,
//!   diagnostics (25/26/28), ring logs (30/36), and upgrades (31/34).
//!   The runtime verifies snapshot hashes and signatures, and the diagnostic
//!   layer executes jobs. The loop never logs envelope payloads because they
//!   can contain secrets.
//! - **Resume state:** implement [`ResumeStateProvider`] to supply
//!   snapshot versions and hashes. The loop never fabricates either.
//! - **Dialing:** [`crate::proxy_dial::ControlDialer`] is injected;
//!   production ends are `ws://` over [`crate::proxy_dial::TcpControlDialer`]
//!   and `wss://` over the pinned-TLS
//!   [`crate::proxy_dial::WssControlDialer`]. The client WebSocket
//!   handshake and framing are tungstenite (see [`tungstenite`]) over the
//!   dialed stream; the hand-rolled [`ws`] framing is retained only
//!   as the server side of loopback test fakes.
//! - **Link state:** `on_connection_state(false)` is the single
//!   transition point where the runtime calls
//!   `MtlsPeerPolicy::set_control_plane_state(false, max_offline)`.

pub mod backoff;
pub mod crl_apply;
pub mod endpoints;
pub mod envelope;
pub mod handle;
pub mod run;
pub mod sha1;
pub(crate) mod status;
pub mod tungstenite;
pub mod ws;
pub use backoff::{Backoff, default_jitter};
pub use crl_apply::{CrlApplyError, CrlApplyTarget, apply_wire_update};
pub use endpoints::{
    EndpointsState, VerifiedEndpoints, endpoints_sign_input, load_last_epoch,
    verify_endpoints_update,
};
pub use envelope::{
    ControlHandler, ControlSender, FnControlHandler, NoopControlHandler, diag_sink, make_envelope,
    payload_kind, reply_envelope,
};

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::{ControlEnvelope, ResumeCheck, UpToDate};
use tokio::sync::{Notify, RwLock, mpsc};

use crate::enroll::EnrolledIdentity;
use crate::proxy_dial::{ControlDialer, Endpoint};

/// Freshness window for `EndpointsUpdate.issued_at_unix` (±300s,
/// protocol §4.1.1 — deliberately wider than the ±60s challenge window).
pub const ENDPOINTS_FRESHNESS_SECS: i64 = 300;
/// Default outbound queue capacity (bounded; see [`ControlSender`]).
pub const DEFAULT_OUTBOUND_CAPACITY: usize = 256;
/// Default decoded-frame cap.
pub const DEFAULT_MAX_FRAME_BYTES: usize = relvo_proto::MAX_CONTROL_FRAME_BYTES;

/// Typed control-loop failure. Display carries only coarse
/// classifications/static reasons — never URLs, tokens, envelope
/// contents, or raw crypto/OS error text.
#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    /// No usable endpoint is configured.
    #[error("no control endpoints")]
    NoEndpoints,
    /// Endpoint text failed to parse as `wss`/`ws`.
    #[error("invalid control endpoint")]
    InvalidEndpoint,
    /// Dial failed (kind only, via `ProxyDialError` mapping upstream).
    #[error("control dial failed")]
    Dial,
    /// Transport closed or framed incorrectly.
    #[error("control transport failed")]
    Transport,
    /// Challenge/auth handshake violated the protocol.
    #[error("control authentication failed: {0}")]
    Auth(&'static str),
    /// A signed message failed verification (static reason).
    #[error("signed control message rejected: {0}")]
    Rejected(&'static str),
    /// Outbound queue is full and the payload class is not droppable.
    #[error("control outbound queue full")]
    QueueFull,
    /// Underlying I/O failed with this error kind.
    #[error("i/o error: {0:?}")]
    Io(io::ErrorKind),
}

impl From<crate::proxy_dial::ProxyDialError> for ConnError {
    fn from(_error: crate::proxy_dial::ProxyDialError) -> Self {
        Self::Dial
    }
}

/// Current time as unix seconds (saturating at `i64::MAX`).
#[must_use]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Resume state supplied by the snapshot layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResumeState {
    pub cluster_epoch: String,
    pub config_version: u64,
    pub snapshot_hash: Vec<u8>,
    pub crl_version: u64,
}

/// Supplies the local resume snapshot for `ResumeCheck`/heartbeats.
pub trait ResumeStateProvider: Send + Sync {
    fn resume_state(&self) -> ResumeState;
}

/// Fixed-state provider (tests and pre-snapshot startup).
#[derive(Clone, Debug, Default)]
pub struct StaticResumeState(pub ResumeState);

impl ResumeStateProvider for StaticResumeState {
    fn resume_state(&self) -> ResumeState {
        self.0.clone()
    }
}

/// Build the post-auth `ResumeCheck` from local state.
#[must_use]
pub fn build_resume_check(state: &ResumeState) -> ResumeCheck {
    ResumeCheck {
        cluster_epoch: state.cluster_epoch.clone(),
        config_version: state.config_version,
        snapshot_hash: state.snapshot_hash.clone(),
        crl_version: state.crl_version,
        protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
        refresh_crl: false,
    }
}

/// Outcome of a `304 UpToDate` reply against local state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeDecision {
    /// Versions agree: no resync needed (304).
    UpToDate,
    /// Server-reported versions differ from local state; the
    /// session is closed and the next connection resyncs via the
    /// snapshot/delta path instead of trusting the reply.
    Mismatch,
}

/// Pure 304 decision: `UpToDate` agrees iff both versions match.
#[must_use]
pub fn decide_up_to_date(local: &ResumeState, reply: &UpToDate) -> ResumeDecision {
    if reply.config_version == local.config_version && reply.crl_version == local.crl_version {
        ResumeDecision::UpToDate
    } else {
        ResumeDecision::Mismatch
    }
}

/// Loop tuning (heartbeat off unless set; production runtime sets
/// a 30s cadence).
#[derive(Clone, Debug)]
pub struct ConnConfig {
    pub heartbeat_interval: Option<Duration>,
    pub outbound_capacity: usize,
    pub max_frame_bytes: usize,
    pub backoff: Backoff,
    pub agent_version: String,
}

impl Default for ConnConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: None,
            outbound_capacity: DEFAULT_OUTBOUND_CAPACITY,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            backoff: Backoff::default(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Cloneable handle to a [`ControlLoop`]: outbound sender, shared
/// endpoint state, and the shutdown signal.
#[derive(Clone)]
pub struct ControlLink {
    sender: ControlSender,
    state: Arc<RwLock<EndpointsState>>,
    shutdown: Arc<Notify>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
}

impl ControlLink {
    #[must_use]
    pub fn sender(&self) -> ControlSender {
        self.sender.clone()
    }

    /// Signal the loop to stop after the current select/shutdown
    /// point (also interrupts backoff sleeps).
    pub fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.shutdown.notify_waiters();
    }

    /// Whether [`Self::stop`] has been signaled.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Snapshot of current endpoint URLs in failover order.
    pub async fn current_endpoints(&self) -> Vec<String> {
        self.state
            .read()
            .await
            .endpoints
            .iter()
            .map(|endpoint| endpoint.url.clone())
            .collect()
    }

    /// Snapshot of current SPKI pin hex strings.
    pub async fn current_pins_hex(&self) -> Vec<String> {
        self.state.read().await.pins_hex.clone()
    }
}

/// The control loop. Construct once, share via `Arc`, call
/// [`ControlLoop::run`] in a spawned task; producers use
/// [`ControlLoop::link`].
pub struct ControlLoop {
    pub(crate) request_full: Notify,
    pub(crate) reports: Arc<status::Reports>,
    pub(crate) probes: Option<Arc<crate::runtime::diagwire::Probes>>,
    identity: Arc<EnrolledIdentity>,
    config: ConnConfig,
    dialer: Arc<dyn ControlDialer>,
    handler: Arc<dyn ControlHandler>,
    resume: Arc<dyn ResumeStateProvider>,
    jitter: Arc<dyn Fn() -> f64 + Send + Sync>,
    link: ControlLink,
    outbound_rx: Mutex<Option<mpsc::Receiver<ControlEnvelope>>>,
    /// Remember signed challenge nonces for the lifetime of the loop so
    /// a replay on reconnect cannot trigger a second signature.
    seen_nonces: Mutex<std::collections::HashSet<[u8; 32]>>,
    /// The supervisor installs the CRL sink once via
    /// [`ControlLoop::set_crl_target`]. Until then, `conn::handle` logs
    /// and drops incoming `CrlUpdate` messages.
    crl_target: Mutex<Option<Arc<crl_apply::CrlApplyTarget>>>,
}

impl ControlLoop {
    /// Build a loop with the default jitter source.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "one-time loop construction")]
    pub fn new(
        identity: Arc<EnrolledIdentity>,
        config: ConnConfig,
        dialer: Arc<dyn ControlDialer>,
        handler: Arc<dyn ControlHandler>,
        resume: Arc<dyn ResumeStateProvider>,
        initial_endpoints: Vec<Endpoint>,
        initial_pins: Vec<[u8; 32]>,
        initial_pins_hex: Vec<String>,
        panel_key: Option<VerifyingKey>,
        cluster_epoch: String,
    ) -> Self {
        Self::with_jitter(
            identity,
            config,
            dialer,
            handler,
            resume,
            Arc::new(default_jitter),
            initial_endpoints,
            initial_pins,
            initial_pins_hex,
            panel_key,
            cluster_epoch,
        )
    }

    /// Build a loop with an injected jitter source (deterministic
    /// tests). Jitter values are clamped into `[0, 1]`.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "one-time loop construction")]
    pub fn with_jitter(
        identity: Arc<EnrolledIdentity>,
        config: ConnConfig,
        dialer: Arc<dyn ControlDialer>,
        handler: Arc<dyn ControlHandler>,
        resume: Arc<dyn ResumeStateProvider>,
        jitter: Arc<dyn Fn() -> f64 + Send + Sync>,
        initial_endpoints: Vec<Endpoint>,
        initial_pins: Vec<[u8; 32]>,
        initial_pins_hex: Vec<String>,
        panel_key: Option<VerifyingKey>,
        cluster_epoch: String,
    ) -> Self {
        let (tx, rx) = mpsc::channel(config.outbound_capacity.max(1));
        let state = Arc::new(RwLock::new(EndpointsState {
            endpoints: initial_endpoints,
            pins: initial_pins,
            pins_hex: initial_pins_hex,
            panel_key,
            cluster_epoch,
            last_epoch: 0,
            epoch_state_path: None,
        }));
        let link = ControlLink {
            sender: ControlSender { tx },
            state,
            shutdown: Arc::new(Notify::new()),
            stopped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        Self {
            identity,
            config,
            dialer,
            handler,
            resume,
            jitter,
            link,
            probes: None,
            reports: Arc::default(),
            request_full: Notify::new(),
            outbound_rx: Mutex::new(Some(rx)),
            seen_nonces: Mutex::new(std::collections::HashSet::new()),
            crl_target: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn link(&self) -> ControlLink {
        self.link.clone()
    }

    /// Install the CRL sink. The supervisor calls this once with a target
    /// built from the runtime's shared `CrlVerifier`. The setter recovers
    /// the lock contents on poisoning and installs the supplied target.
    pub fn set_crl_target(&self, target: Arc<crl_apply::CrlApplyTarget>) {
        match self.crl_target.lock() {
            Ok(mut slot) => *slot = Some(target),
            Err(poisoned) => *poisoned.into_inner() = Some(target),
        }
    }

    /// Currently installed wire-CRL sink, if the supervisor wired one.
    #[must_use]
    pub fn crl_target(&self) -> Option<Arc<crl_apply::CrlApplyTarget>> {
        match self.crl_target.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Set the endpoint epoch file and reload `last_epoch` from `path`
    /// to reject stale `EndpointsUpdate` messages across restarts.
    /// A missing file indicates first boot. Corrupt state fails closed.
    pub async fn set_endpoints_epoch_state(
        &self,
        path: std::path::PathBuf,
    ) -> Result<(), ConnError> {
        let mut state = self.link.state.write().await;
        state.set_epoch_state_path(path)
    }

    /// Run until [`ControlLink::stop`] is signaled. Reconnects with
    /// failover + jittered backoff; returns `Err` only when no
    /// endpoint is configured at all.
    pub async fn run(self: Arc<Self>) -> Result<(), ConnError> {
        run::run_loop(self).await
    }
}
