//! Agent WSS Hub: challenge authentication, resume
//! negotiation (`304 UpToDate` / signed delta / full snapshot),
//! debounced snapshot push, CRL/endpoints broadcast, quota budget
//! hints, inbound agent report routing, and the pending-reply
//! registry for hub-initiated requests.
//!
//! Wire framing: one prost-encoded `ControlEnvelope` per binary WS
//! message (agent `conn` is the ground truth). The axum adapter in
//! [`ws`] only adapts sockets to the channel-based session core in
//! [`session`], which tests drive directly with fake seams.
//!
//! Version semantics:
//! - `cluster_epoch` binds snapshot, CRL and endpoint signatures.
//!   `AuthResponse.cluster_epoch` must be non-empty and match the hub
//!   epoch. The v2 challenge signature also binds the echoed epoch.
//! - Per-node `config_version` is `NODE.config_version` with negative
//!   values clamped to zero before conversion to `u64`. Route
//!   transactions increment it for affected nodes.
//!   The snapshot hash is authoritative for content.
//! - Delta only when `ResumeCheck` matches the tracked
//!   agent-expected hash (full-kind after full, delta-kind after
//!   delta), the step is exactly +1 (agent `apply_delta`
//!   invariant), diffed vs the stored baseline; else full.

pub mod db;
pub mod flow;
pub mod handlers;
pub mod inspection;
pub mod limits;
mod measurements;
pub mod pending;
pub mod pump;
pub mod push;
pub mod reports;
pub mod seams;
pub mod session;
mod session_ready;
pub mod signer;
mod snapshot_access;
pub mod snapshot_db;
pub mod snapshot_map;
mod snapshot_roles;
mod stages;
mod throughput;
pub mod upgrade;
pub mod web;
pub mod ws;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use dashmap::DashMap;
use relvo_proto::v1::ControlEnvelope;
use relvo_proto::v1::control_envelope::Payload;
use tokio::sync::{Mutex, mpsc, watch};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::state::HubSender;
use crate::traits::EventBus;

pub use pending::PendingRegistry;
pub use seams::{
    CertRenewer, CrlSource, HintSource, NodeKeySource, NodeSnapshot, RouteStatusSink,
    RouteStatusUpsert, SnapshotSource, TrafficSink, now_unix,
};
pub use signer::PanelSigner;

pub use limits::HubLimits;

/// Dependencies supplied by the binary or built from the database
/// and services by `Hub::from_state`.
pub struct HubDeps {
    pub cluster_epoch: String,
    pub event_bus: Arc<dyn EventBus>,
    pub keys: Arc<dyn NodeKeySource>,
    pub snapshots: Arc<dyn SnapshotSource>,
    pub statuses: Arc<dyn RouteStatusSink>,
    pub traffic: Arc<dyn TrafficSink>,
    pub crl: Arc<dyn CrlSource>,
    pub certs: Arc<dyn CertRenewer>,
    pub hints: Arc<dyn HintSource>,
    pub signer: Arc<dyn PanelSigner>,
    pub nonce_cache: Arc<relvo_crypto::ed25519::NonceCache>,
    pub limits: HubLimits,
    /// Optional mirror of `AppState.hub_registry`. The hub maintains
    /// one sender per node in both maps, replacing it on reconnect
    /// and removing it on disconnect.
    pub hub_registry: Option<Arc<DashMap<Uuid, HubSender>>>,
}

/// One connected agent's outbound slot.
pub(crate) struct Slot {
    session_id: Uuid,
    /// Scoped to one authenticated connection. Reconnects need a fresh report.
    prepared: stages::Prepared,
    pub tx: HubSender,
    pub close: watch::Sender<bool>,
    /// Set once, only after a verified session submits its `ResumeCheck`.
    pub resumed: std::sync::OnceLock<()>,
    /// The first resume needed a CRL seed but no signed list was available.
    /// Scoped to this authenticated session, never to the node across reconnects.
    crl_seed_pending: std::sync::atomic::AtomicBool,
    pub udp_mux: std::sync::OnceLock<bool>,
    pub diag_session: std::sync::OnceLock<Option<Uuid>>,
    /// Includes denied grant candidates awaiting issuance or renewed approval.
    pub refresh_grants: std::sync::atomic::AtomicBool,
}

/// Last snapshot queued to a node plus the hash kind the agent
/// will echo for it: full-kind hash after a full snapshot,
/// delta-kind `snapshot_hash` after a signed delta (agent
/// `snapshot/state.rs` stores the verified hash of what it
/// applied). `ResumeCheck` matching compares against
/// `expected_hash`; content diffs use `snapshot`.
pub(crate) struct SentBaseline {
    pub snapshot: NodeSnapshot,
    pub expected_hash: [u8; 32],
    /// The wire digest was recorded with a successful status commit.
    pub confirmed: bool,
    /// Only signed rules whose latest write failed. A previous successful
    /// row at the same version must not suppress their replay.
    pub retry_status: std::collections::HashSet<Uuid>,
}

pub struct Hub {
    inspection: std::sync::OnceLock<Arc<dyn inspection::InspectionSource>>,
    flow: std::sync::OnceLock<Arc<dyn flow::FlowCoordinator>>,
    session_extension: std::sync::OnceLock<Box<SessionExtension>>,
    rule_reports: std::sync::OnceLock<Arc<dyn reports::RuleReports>>,
    pub(crate) cluster_epoch: String,
    pub(crate) event_bus: Arc<dyn EventBus>,
    pub(crate) keys: Arc<dyn NodeKeySource>,
    pub(crate) snapshots: Arc<dyn SnapshotSource>,
    pub(crate) statuses: Arc<dyn RouteStatusSink>,
    pub(crate) traffic: Arc<dyn TrafficSink>,
    pub(crate) crl: Arc<dyn CrlSource>,
    pub(crate) certs: Arc<dyn CertRenewer>,
    pub(crate) hints: Arc<dyn HintSource>,
    pub(crate) signer: Arc<dyn PanelSigner>,
    pub(crate) nonce_cache: Arc<relvo_crypto::ed25519::NonceCache>,
    pub(crate) limits: HubLimits,
    pub(crate) external_registry: Option<Arc<DashMap<Uuid, HubSender>>>,
    slots: DashMap<Uuid, Arc<Slot>>,
    /// Last snapshot successfully queued per node (delta baseline
    /// plus the agent-expected hash kind; see [`SentBaseline`]).
    pub(crate) sent: DashMap<Uuid, SentBaseline>,
    /// Live WS connections (all) and pre-auth subset.
    pub(crate) live_connections: std::sync::atomic::AtomicUsize,
    pub(crate) pre_auth_connections: std::sync::atomic::AtomicUsize,
    /// Serialize pushes, presence and session status. The owner survives a
    /// forced slot removal until the session has announced its departure.
    push_locks: DashMap<Uuid, Arc<Mutex<Option<Uuid>>>>,
    /// `route_id` -> nodes last known to carry it (deleted-route
    /// push fallback; maintained on every successful push).
    pub(crate) route_nodes: DashMap<Uuid, Vec<Uuid>>,
    /// Optional, bounded OS measurements. The control session never waits
    /// on storage and never retains an entire per-rule rates message here.
    interface_samples: std::sync::OnceLock<
        tokio::sync::mpsc::Sender<crate::services::rollup::interfaces::Reading>,
    >,
    /// Monotonic per-user `QuotaBudgetHint.version` counters.
    hint_versions: DashMap<String, Arc<AtomicU64>>,
    /// Monotonic `EndpointsUpdate.epoch` counter (persisted
    /// when a store file is wired via
    /// [`Hub::set_endpoints_epoch_store`]; agents reject epochs
    /// `<=` the last they persisted, so a reset to 0 on restart
    /// would strand every agent).
    endpoints_epoch: AtomicU64,
    endpoints_epoch_path: std::sync::RwLock<Option<std::path::PathBuf>>,
    endpoints_epoch_write_lock: std::sync::Mutex<()>,
    pub(crate) pending: PendingRegistry,
    measurements: throughput::Reservations,
    diagnostic_members: std::sync::OnceLock<Arc<dyn relvo_proto::diag::Members>>,
    pub(crate) pump_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "redacted summary debug by design"
)]
impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("cluster_epoch", &self.cluster_epoch)
            .field("connected_nodes", &self.slots.len())
            .field("limits", &self.limits)
            .finish()
    }
}

/// Editions may attach recipient-specific metadata to authenticated sessions.
type SessionExtension = dyn Fn(Uuid, &dyn PanelSigner) -> (&'static str, Vec<u8>) + Send + Sync;

impl Hub {
    pub fn set_session_extension(
        &self,
        extension: Box<SessionExtension>,
    ) -> Result<(), &'static str> {
        self.session_extension
            .set(extension)
            .map_err(|_| "session extension already set")
    }

    pub(crate) fn session_data(&self, node: Uuid) -> Option<(&'static str, Vec<u8>)> {
        self.session_extension
            .get()
            .map(|extension| extension(node, self.signer.as_ref()))
    }

    fn extend_session(&self, node: Uuid, envelope: &mut ControlEnvelope) {
        if let Some((key, value)) = self.session_data(node) {
            envelope.pro_extensions.insert(key.into(), value);
        }
    }
}

impl Hub {
    /// Consume authenticated OS counters outside the control read loop.
    /// The panel owns the future alongside its other background workers.
    pub fn interface_recorder(
        &self,
        db: sea_orm::DatabaseConnection,
    ) -> impl std::future::Future<Output = ()> + Send + 'static + use<> {
        let limit = self.limits.metrics_cache_nodes;
        let (tx, rx) = tokio::sync::mpsc::channel(limit.clamp(32, 8192));
        if limit != 0 && self.interface_samples.set(tx).is_err() {
            tracing::warn!("interface recorder already installed");
        }
        crate::services::rollup::interfaces::record(db, rx, limit)
    }

    #[must_use]
    pub fn new(deps: HubDeps) -> Arc<Self> {
        let pending = PendingRegistry::new(
            deps.limits.pending_global,
            deps.limits.pending_per_node,
            deps.limits.pending_ttl,
        );
        Arc::new(Self {
            cluster_epoch: deps.cluster_epoch,
            event_bus: deps.event_bus,
            keys: deps.keys,
            snapshots: deps.snapshots,
            statuses: deps.statuses,
            traffic: deps.traffic,
            crl: deps.crl,
            certs: deps.certs,
            hints: deps.hints,
            signer: deps.signer,
            session_extension: std::sync::OnceLock::new(),
            rule_reports: std::sync::OnceLock::new(),
            inspection: std::sync::OnceLock::new(),
            flow: std::sync::OnceLock::new(),
            nonce_cache: deps.nonce_cache,
            limits: deps.limits,
            external_registry: deps.hub_registry,
            slots: DashMap::new(),
            sent: DashMap::new(),
            live_connections: std::sync::atomic::AtomicUsize::new(0),
            pre_auth_connections: std::sync::atomic::AtomicUsize::new(0),
            push_locks: DashMap::new(),
            route_nodes: DashMap::new(),
            interface_samples: std::sync::OnceLock::new(),
            hint_versions: DashMap::new(),
            endpoints_epoch: AtomicU64::new(0),
            endpoints_epoch_path: std::sync::RwLock::new(None),
            endpoints_epoch_write_lock: std::sync::Mutex::new(()),
            pending,
            measurements: throughput::Reservations::default(),
            diagnostic_members: std::sync::OnceLock::new(),
            pump_handle: Mutex::new(None),
        })
    }

    #[must_use]
    pub fn cluster_epoch(&self) -> &str {
        &self.cluster_epoch
    }

    #[must_use]
    pub fn limits(&self) -> HubLimits {
        self.limits
    }

    #[must_use]
    pub fn pending(&self) -> &PendingRegistry {
        &self.pending
    }

    /// Node ids with a live slot.
    #[must_use]
    pub fn connected_nodes(&self) -> Vec<Uuid> {
        self.slots.iter().map(|kv| *kv.key()).collect()
    }

    #[must_use]
    pub fn is_connected(&self, node_id: Uuid) -> bool {
        self.slots.contains_key(&node_id)
    }

    /// Spawn a session core over channel transport. Returns the
    /// outbound receiver (WS writer / test collector). The session
    /// registers itself after authentication.
    #[must_use]
    pub fn spawn_session(
        self: &Arc<Self>,
        inbound: mpsc::Receiver<ControlEnvelope>,
    ) -> mpsc::Receiver<ControlEnvelope> {
        self.spawn_bound_session(inbound, None)
    }

    fn spawn_bound_session(
        self: &Arc<Self>,
        inbound: mpsc::Receiver<ControlEnvelope>,
        peer: Option<crate::services::ca::control::ControlPeer>,
    ) -> mpsc::Receiver<ControlEnvelope> {
        let (outbound_tx, outbound_rx) = mpsc::channel(self.limits.outbound_per_node.max(1));
        let hub = self.clone();
        tokio::spawn(async move {
            session::run_session(hub, inbound, outbound_tx, peer).await;
        });
        outbound_rx
    }

    pub(crate) fn push_lock(&self, node_id: Uuid) -> Arc<Mutex<Option<Uuid>>> {
        self.push_locks
            .entry(node_id)
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    }

    /// Register (or replace) the node's outbound slot. A replaced
    /// stale session is signalled to close; returns the close watch
    /// receiver for the owning session.
    pub(crate) fn open_slot(
        &self,
        node_id: Uuid,
        tx: HubSender,
        session_id: Uuid,
    ) -> watch::Receiver<bool> {
        let (close_tx, close_rx) = watch::channel(false);
        let slot = Arc::new(Slot {
            session_id,
            prepared: stages::Prepared::default(),
            tx: tx.clone(),
            close: close_tx,
            resumed: std::sync::OnceLock::new(),
            crl_seed_pending: false.into(),
            udp_mux: std::sync::OnceLock::new(),
            diag_session: std::sync::OnceLock::new(),
            refresh_grants: std::sync::atomic::AtomicBool::new(false),
        });
        if let Some(old) = self.slots.insert(node_id, slot) {
            self.invalidate_stages(&old);
            let _ = old.close.send(true);
        }
        if let Some(reg) = &self.external_registry {
            reg.insert(node_id, tx);
        }
        close_rx
    }

    /// Remove the node's slot only if it is still `slot_tx`'s
    /// channel (a newer session may already have replaced it).
    pub(crate) fn close_slot_if_current(&self, node_id: Uuid, slot_tx: &HubSender) -> bool {
        if let Some((_, slot)) = self
            .slots
            .remove_if(&node_id, |_, slot| slot.tx.same_channel(slot_tx))
        {
            self.invalidate_stages(&slot);
            if let Some(reg) = &self.external_registry {
                reg.remove_if(&node_id, |_, tx| tx.same_channel(slot_tx));
            }
            return true;
        }
        false
    }

    /// Disconnect a node: drop its slot, signal its session to
    /// close, drop its pending waiters. Idempotent.
    pub fn disconnect(&self, node_id: Uuid) {
        if let Some((_, slot)) = self.slots.remove(&node_id) {
            self.invalidate_stages(&slot);
            if let Some(reg) = &self.external_registry {
                reg.remove_if(&node_id, |_, tx| tx.same_channel(&slot.tx));
            }
            self.pending.remove_node(node_id);
            let _ = slot.close.send(true);
        }
    }

    pub(crate) fn slot(&self, node_id: Uuid) -> Option<Arc<Slot>> {
        self.slots.get(&node_id).map(|v| v.clone())
    }

    pub(crate) fn next_hint_version(&self, user_id: &str) -> u64 {
        use std::sync::atomic::Ordering;
        self.hint_versions
            .entry(user_id.to_owned())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .fetch_add(1, Ordering::SeqCst)
            + 1
    }

    /// Wire the append-only endpoints-epoch store file and seed
    /// the counter from it (max line wins, so a torn final append
    /// cannot roll the counter back). The hub persists this counter
    /// independently of `cluster_epoch` in the panel secret directory
    /// next to `ca_master.key`. Each increment is synced before return.
    /// Without a wired store the counter is in-memory only (tests).
    pub fn set_endpoints_epoch_store(&self, path: std::path::PathBuf) {
        use std::io::Read as _;
        use std::sync::atomic::Ordering;
        let mut restored: u64 = 0;
        match std::fs::File::open(&path) {
            Ok(file) => {
                let mut text = String::new();
                let mut bounded = file.take(16 * 1024 * 1024 + 1);
                if bounded.read_to_string(&mut text).is_ok() {
                    for line in text.lines() {
                        if let Ok(value) = line.trim().parse::<u64>() {
                            restored = restored.max(value);
                        }
                    }
                } else {
                    tracing::warn!(
                        restored = restored,
                        "endpoints epoch store unreadable; starting from in-memory counter"
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(error = %err, "endpoints epoch store open failed; starting from in-memory counter");
            }
        }

        if restored > 0 {
            self.endpoints_epoch.fetch_max(restored, Ordering::SeqCst);
            tracing::info!(restored, "endpoints epoch counter restored from store");
        }
        if let Ok(mut slot) = self.endpoints_epoch_path.write() {
            *slot = Some(path);
        }
    }

    /// Current endpoints-epoch counter value (last issued, or the
    /// restored seed before any new issuance).
    #[must_use]
    pub fn current_endpoints_epoch(&self) -> u64 {
        self.endpoints_epoch
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn persist_endpoints_epoch(&self, value: u64) -> Result<(), ApiError> {
        use std::io::Write as _;
        let path = match self.endpoints_epoch_path.read() {
            Ok(slot) => slot.clone(),
            Err(_) => None,
        };
        // Unwired store: in-memory only, never fails.
        let Some(path) = path else { return Ok(()) };
        let _guard = self
            .endpoints_epoch_write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let persist = |path: &std::path::Path| -> std::io::Result<()> {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)?;
            file.write_all(format!("{value}\n").as_bytes())?;
            file.sync_all()
        };
        persist(&path).map_err(|err| {
            // Loud AND propagated: the caller must not broadcast
            // an epoch that a restart would reissue (agents reject
            // epochs `<=` the last they persisted). The in-memory
            // counter stays advanced, so the next successful
            // persist appends a strictly higher value and the
            // store self-heals once the failure clears.
            tracing::error!(epoch = value, error = %err, "endpoints epoch persist failed");
            ApiError::internal(format!("endpoints epoch persist failed: {err}"))
        })
    }

    /// Issue the next endpoints epoch. Fallible only when a store
    /// file is wired (`set_endpoints_epoch_store`): then the value
    /// is persisted (append + fsync) before it is returned, and a
    /// persist failure is an `Err` the caller must surface instead
    /// of broadcasting. Unwired (tests), this never fails.
    pub(crate) fn try_next_endpoints_epoch(&self) -> Result<u64, ApiError> {
        use std::sync::atomic::Ordering;
        let value = self.endpoints_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        // Write-through BEFORE returning: the epoch must survive a
        // crash between issuance and any later restart.
        self.persist_endpoints_epoch(value)?;
        Ok(value)
    }

    /// Queue one payload envelope to a connected node. Bounded:
    /// a full outbound queue disconnects the slow node (never
    /// blocks the caller, never silently drops a delta — recovery
    /// is the next `ResumeCheck`).
    pub fn send_to_node(&self, node_id: Uuid, payload: Payload) -> Result<String, ApiError> {
        self.send_envelope(node_id, make_envelope(payload, "", ""))
    }

    /// Queue a pre-built envelope (session replies use this path
    /// via the session's direct sender; this is the registry path).
    pub fn send_envelope(
        &self,
        node_id: Uuid,
        envelope: ControlEnvelope,
    ) -> Result<String, ApiError> {
        let msg_id = envelope.msg_id.clone();
        let Some(slot) = self.slot(node_id) else {
            return Err(ApiError::not_found("agent node not connected"));
        };
        // Enforce the same trust boundary for the typed and generic send APIs.
        if let Some(Payload::UpgradeTask(task)) = &envelope.payload {
            upgrade::verify_for_forwarding(task, &self.signer.verifying_key())?;
        }
        // Clone the sender out; never hold a DashMap guard over send.
        match slot.tx.try_send(envelope) {
            Ok(()) => Ok(msg_id),
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(node_id = %node_id, "hub outbound queue full; disconnecting slow node");
                self.disconnect(node_id);
                Err(ApiError::new(
                    ErrorCode::RateLimited,
                    "agent outbound queue full; node disconnected",
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.disconnect(node_id);
                Err(ApiError::not_found("agent node not connected"))
            }
        }
    }

    /// Register a pending waiter and dispatch its request with the
    /// given correlation ID for diagnostics, reachability probes or
    /// ring-log retrieval. The returned receiver ends on
    /// timeout expiry (registry TTL), disconnect, or when the
    /// caller drops it; callers typically wrap with their own
    /// `tokio::time::timeout`.
    pub fn dispatch_with_pending(
        &self,
        node_id: Uuid,
        payload: Payload,
        correlation_id: &str,
    ) -> Result<(String, mpsc::Receiver<ControlEnvelope>), ApiError> {
        self.dispatch_web_request(node_id, payload, correlation_id, None)
    }

    pub(crate) fn dispatch_web_request(
        &self,
        node_id: Uuid,
        payload: Payload,
        correlation_id: &str,
        viewer: Option<web::DiagViewer>,
    ) -> Result<(String, mpsc::Receiver<ControlEnvelope>), ApiError> {
        use pending::{Binding, ReplyKind};
        let binding = viewer.and_then(|viewer| {
            let (kind, id) = match &payload {
                Payload::DiagTaskRequest(req) => (ReplyKind::Progress, &req.task_id),
                Payload::ReachabilityProbeRequest(req) => (ReplyKind::Reachability, &req.probe_id),
                _ => return None,
            };
            Some(Binding {
                viewer,
                kind,
                expected_id: id.clone(),
            })
        });
        let envelope = make_envelope(payload, correlation_id, "");
        let msg_id = envelope.msg_id.clone();
        let rx = self
            .pending
            .register_bound(node_id, correlation_id, &msg_id, binding)?;
        match self.send_envelope(node_id, envelope) {
            Ok(_) => Ok((msg_id, rx)),
            Err(err) => {
                // Roll back the just-registered waiter: an unsent
                // request must not linger until TTL holding a
                // global/per-node slot (disconnect race).
                self.pending.remove_pending(correlation_id, &msg_id);
                Err(err)
            }
        }
    }

    /// Await the next pending reply. `Err(Conflict)` on timeout or
    /// channel close (the frozen `ErrorCode` set has no timeout
    /// variant).
    pub async fn recv_pending(
        rx: &mut mpsc::Receiver<ControlEnvelope>,
        timeout: Duration,
    ) -> Result<ControlEnvelope, ApiError> {
        match tokio::time::timeout(timeout, rx.recv()).await {
            Ok(Some(envelope)) => Ok(envelope),
            Ok(None) => Err(ApiError::new(
                ErrorCode::Conflict,
                "pending reply channel closed",
            )),
            Err(_) => Err(ApiError::new(
                ErrorCode::Conflict,
                "pending reply timed out",
            )),
        }
    }
}

/// Build a hub envelope with a fresh msg id and current timestamp.
#[must_use]
pub fn make_envelope(payload: Payload, correlation_id: &str, reply_to: &str) -> ControlEnvelope {
    ControlEnvelope {
        msg_id: Uuid::new_v4().to_string(),
        sent_at_unix: now_unix(),
        correlation_id: correlation_id.to_owned(),
        reply_to: reply_to.to_owned(),
        payload: Some(payload),
        pro_extensions: std::collections::HashMap::new(),
    }
}

/// Reply envelope: same correlation as the inbound request,
/// `reply_to` set to its `msg_id` (protocol §4.1.2 pairing).
#[must_use]
pub fn reply_envelope(inbound: &ControlEnvelope, payload: Payload) -> ControlEnvelope {
    make_envelope(payload, &inbound.correlation_id, &inbound.msg_id)
}
