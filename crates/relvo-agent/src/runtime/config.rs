//! Runtime configuration and the injected control-link seam.
//!
//! The `conn` module owns the WSS control connection. This module defines
//! the interfaces that connect it to the runtime.
//! - outbound envelopes go through an `Arc<dyn Fn(ControlEnvelope)>`
//!   sink (conn serializes/sends; runtime never touches sockets for
//!   control traffic);
//! - link liveness is a [`LinkState`] written by conn and read by the
//!   runtime's offline/WAL logic (no lock held across `.await`);
//! - transports/DNS/pipes arrive as shared `Arc`s from conn/enroll.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use relvo_core::ListenerConfig;
use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::ControlEnvelope;
use thiserror::Error;
use uuid::Uuid;

use crate::snapshot::SnapshotStoreError;
use crate::wal::WalError;

/// Outbound control-envelope sink supplied by the conn layer.
pub type EnvelopeSink = dyn Fn(ControlEnvelope) + Send + Sync;

/// Access scoped to one authenticated rule. Implementations enforce
/// presentation and stream admission through the same verifier.
pub trait GrantAccess: relvo_core::PeerGrantVerifier {
    /// Called only after validating a selected ingress path against its
    /// signed rule. A provider can bind its credential to this connection.
    fn present(&self, proof: &[u8]) -> Result<Vec<u8>, relvo_core::CoreError> {
        Ok(proof.to_vec())
    }

    /// Cheap binding check only. Full verification still runs before dial.
    fn matches_presentation(&self, proof: &[u8], wire: &[u8]) -> bool {
        proof == wire
    }

    /// Publish only after the runtime commits this view.
    fn publish(&self) {}

    /// Matching nonempty values allow stream continuity for the same
    /// unexpired identity and proof. The default cuts existing streams.
    fn continuity(&self) -> Option<&[u8]> {
        None
    }
}

pub struct GrantAuthorization {
    pub verifier: Arc<dyn GrantAccess>,
    pub expires_at_unix: i64,
}

/// One provider per runtime. Previews use an independent instance.
pub trait GrantProvider: Send + Sync {
    /// Start processing a new authenticated view.
    fn begin(&mut self) {}

    fn authorize(
        &mut self,
        epoch: &str,
        recipient: Uuid,
        rule: &relvo_proto::v1::RuleSpec,
    ) -> Result<GrantAuthorization, &'static str>;
}

/// Construct the external verifier with the runtime's private state directory.
pub type GrantFactory = dyn Fn(&std::path::Path) -> Box<dyn GrantProvider> + Send + Sync;

/// Shared control-link liveness, written by conn, read by runtime.
#[derive(Debug, Default)]
pub struct LinkState {
    connected: AtomicBool,
    last_connected_unix: AtomicI64,
    disconnected_at_unix: AtomicI64,
}

impl LinkState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_connected(&self, connected: bool, now_unix: i64) {
        let was_connected = self.connected.swap(connected, Ordering::Relaxed);
        if connected {
            self.last_connected_unix.store(now_unix, Ordering::Relaxed);
            self.disconnected_at_unix.store(0, Ordering::Relaxed);
        } else if was_connected {
            self.disconnected_at_unix.store(now_unix, Ordering::Relaxed);
        }
    }

    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// Last unix second the link was (re)established; 0 = never.
    #[must_use]
    pub fn last_connected_unix(&self) -> i64 {
        self.last_connected_unix.load(Ordering::Relaxed)
    }

    /// Unix second of the last true→false transition; 0 = not currently
    /// marked disconnected-after-connected.
    #[must_use]
    pub fn disconnected_at_unix(&self) -> i64 {
        self.disconnected_at_unix.load(Ordering::Relaxed)
    }

    /// Seconds since the link dropped. `None` when connected, never
    /// connected-then-dropped, or the disconnect was cleared by a
    /// reconnect.
    #[must_use]
    pub fn offline_secs(&self, now_unix: i64) -> Option<u64> {
        let disconnected = self.disconnected_at_unix();
        if disconnected <= 0 {
            return None;
        }
        Some(u64::try_from((now_unix - disconnected).max(0)).unwrap_or(0))
    }
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("snapshot error: {0}")]
    Snapshot(#[from] SnapshotStoreError),
    #[error("wal error: {0}")]
    Wal(#[from] WalError),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("engine error: {0}")]
    Engine(io::Error),
    #[error("tunnel server not installed (owned TransportRegistry/DnsResolver required)")]
    TunnelNotInstalled,
    #[error("state lock poisoned")]
    LockPoisoned,
}

#[derive(Clone)]
pub struct RuntimeConfig {
    pub inspection: Option<Arc<dyn crate::inspection::InspectionClient>>,
    pub(crate) source_audit: Option<Arc<crate::source_audit::SourceLog>>,
    pub flow: Option<Arc<dyn crate::flow::FlowClient>>,
    pub diagnostic_members: Option<Arc<dyn relvo_proto::diag::Members>>,
    pub node_id: Uuid,
    pub state_dir: PathBuf,
    pub panel_verifying_key: VerifyingKey,
    /// `pro_extensions` keys this build understands; anything else in a
    /// message's `required_extensions` rejects it fail-closed.
    pub known_extensions: HashSet<String>,
    /// Runtime-only intersection with authenticated transport registrations.
    pub(super) assigned_streams: HashSet<String>,
    pub(super) enrolled_cdn: bool,
    pub(super) websocket_listeners: relvo_transport::registry::WebSocketListeners,
    pub(super) assigned_udp: HashSet<String>,
    pub(super) assigned_reverse: HashSet<String>,
    /// Offline cap (canonical semantics, agent-wide): `None`
    /// (default) = forwarding from the last verified snapshot
    /// indefinitely AND mTLS cert grace until cert expiry (the
    /// link observer translates `None` via
    /// `relvo_crypto::crl::effective_offline_grace_secs` at disconnect; this
    /// runtime field only drives `max_offline_exceeded`).
    /// `Some(cap)` caps both: grace = `cap` verbatim and the
    /// supervisor force-flushes per tick once exceeded (it does
    /// not tear down listeners — forwarding continuity from the
    /// last snapshot is the documented behavior; the enforceable
    /// observables are the grace deadline + flush pressure).
    pub max_offline_secs: Option<u64>,
    pub sample_interval: Duration,
    pub metrics_interval: Duration,
    /// Accumulated sampled bytes at which traffic flushes early instead
    /// of waiting for the sample tick (also on quota hints).
    pub early_flush_bytes: u64,
    /// Tunnel listener configurations for `listen_tunnel`. The caller
    /// owns the accept loops.
    pub tunnel_listens: Vec<ListenerConfig>,
    pub tunnel_idle_timeout: Option<Duration>,
    pub tunnel_max_connections: usize,
    pub agent_version: String,
    pub wal_config: crate::wal::WalConfig,
    pub socket_buffer_bytes: Option<usize>,
    /// Product supervisor opt-in. Embedders keep their explicit worker count.
    pub(crate) automatic_udp_queues: bool,
    pub udp_workers: NonZeroUsize,
    pub udp_capacity: NonZeroUsize,
    pub udp_idle_secs: NonZeroU64,
    /// Source IP for direct egress sockets (`SocketOptions.bind_ip`).
    pub direct_bind_ip: Option<IpAddr>,
    /// Selector factory handed to every `RuleManager` minted in
    /// reconcile. `None` (default) = static selector (the decision
    /// itself); threaded from `SupervisorConfig::selector_factory`.
    pub selector_factory: Option<Arc<relvo_core::engine::SelectorFactory>>,
    /// Construct a runtime provider. Access is scoped to one signed view.
    pub grant_factory: Option<Arc<GrantFactory>>,
    /// Shared CRL verifier installed verbatim when `Some` (the
    /// supervisor passes the one `Arc` also used by the control
    /// dialer policy and the tunnel factory, so every handshake
    /// observes the same snapshot). `None` (default) = the runtime
    /// builds a fresh verifier from `panel_verifying_key`.
    pub crl_verifier: Option<Arc<relvo_crypto::crl::CrlVerifier>>,
}

// Manual `Debug`: the dyn factory/verifier fields carry no `Debug`
// impl; report their presence instead of the values.
impl std::fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("inspection", &self.inspection.is_some())
            .field("source_audit", &self.source_audit.is_some())
            .field("websocket_listeners", &"<local configuration>")
            .field("flow", &self.flow.is_some())
            .field("diagnostic_members", &self.diagnostic_members.is_some())
            .field("node_id", &self.node_id)
            .field("state_dir", &self.state_dir)
            .field("panel_verifying_key", &self.panel_verifying_key)
            .field("known_extensions", &self.known_extensions)
            .field("assigned_streams", &self.assigned_streams)
            .field("enrolled_cdn", &self.enrolled_cdn)
            .field("assigned_udp", &self.assigned_udp)
            .field("assigned_reverse", &self.assigned_reverse)
            .field("max_offline_secs", &self.max_offline_secs)
            .field("sample_interval", &self.sample_interval)
            .field("metrics_interval", &self.metrics_interval)
            .field("early_flush_bytes", &self.early_flush_bytes)
            .field("tunnel_listens", &self.tunnel_listens)
            .field("tunnel_idle_timeout", &self.tunnel_idle_timeout)
            .field("tunnel_max_connections", &self.tunnel_max_connections)
            .field("agent_version", &self.agent_version)
            .field("wal_config", &self.wal_config)
            .field("socket_buffer_bytes", &self.socket_buffer_bytes)
            .field("automatic_udp_queues", &self.automatic_udp_queues)
            .field("udp_workers", &self.udp_workers)
            .field("udp_capacity", &self.udp_capacity)
            .field("udp_idle_secs", &self.udp_idle_secs)
            .field("direct_bind_ip", &self.direct_bind_ip)
            .field("selector_factory", &self.selector_factory.is_some())
            .field("crl_verifier", &self.crl_verifier.is_some())
            .field("grant_factory", &self.grant_factory.is_some())
            .finish()
    }
}

impl RuntimeConfig {
    pub(super) fn register_transports(
        &mut self,
        transports: &relvo_transport::registry::TransportRegistry,
    ) {
        // A declared extension alone cannot authorize a plain factory.
        // Use this intersection for both initial WAL replay and live updates.
        self.enrolled_cdn = transports.has_enrolled_cdn();
        self.websocket_listeners = transports.websocket_listeners();
        self.assigned_streams = self
            .known_extensions
            .iter()
            .filter(|scheme| transports.is_assigned_stream(scheme))
            .cloned()
            .collect();
        self.assigned_udp = self
            .assigned_streams
            .iter()
            .filter(|scheme| transports.is_assigned_udp(scheme))
            .cloned()
            .collect();
        self.assigned_reverse = self
            .assigned_streams
            .iter()
            .filter(|scheme| transports.return_capacity(scheme) > 0)
            .cloned()
            .collect();
        self.known_extensions.retain(|scheme| {
            crate::config::tunnel::extension(scheme).is_none()
                || self.assigned_streams.contains(scheme)
        });
    }

    #[must_use]
    pub fn new(node_id: Uuid, panel_verifying_key: VerifyingKey, state_dir: PathBuf) -> Self {
        Self {
            node_id,
            state_dir,
            panel_verifying_key,
            inspection: None,
            source_audit: None,
            flow: None,
            diagnostic_members: None,
            known_extensions: HashSet::new(),
            assigned_streams: HashSet::new(),
            enrolled_cdn: false,
            websocket_listeners: relvo_transport::registry::WebSocketListeners::default(),
            assigned_udp: HashSet::new(),
            assigned_reverse: HashSet::new(),
            max_offline_secs: None,
            sample_interval: Duration::from_secs(10),
            metrics_interval: Duration::from_secs(30),
            early_flush_bytes: 500 * 1024 * 1024,
            tunnel_listens: Vec::new(),
            tunnel_idle_timeout: Some(Duration::from_secs(300)),
            tunnel_max_connections: relvo_core::tunnel_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            wal_config: crate::wal::WalConfig::default(),
            socket_buffer_bytes: None,
            automatic_udp_queues: false,
            udp_workers: NonZeroUsize::new(4).unwrap_or(NonZeroUsize::MIN),
            udp_capacity: NonZeroUsize::new(1024).unwrap_or(NonZeroUsize::MIN),
            udp_idle_secs: NonZeroU64::new(60).unwrap_or(NonZeroU64::MIN),
            direct_bind_ip: None,
            selector_factory: None,
            crl_verifier: None,
            grant_factory: None,
        }
    }

    #[must_use]
    pub fn snapshot_path(&self) -> PathBuf {
        self.state_dir.join("snapshot.wal")
    }

    #[must_use]
    pub fn wal_path(&self) -> PathBuf {
        self.state_dir.join("traffic.wal")
    }
}
