//! The agent runtime supervisor applies verified snapshots to the engine
//! and tunnel policy. It also handles traffic WAL flushes and acknowledgments,
//! quota hints, system metrics, and diagnostics (`crate::diag::DiagState`).
//!
//! Ownership: `AgentRuntime` is driven by one supervisor task (`&mut self`
//! for snapshot application; `&self` for flush/metrics/diag queries).
//! clone the `Arc` and never hold a lock across `.await`. One engine
//! manager per signed epoch reconciles full and delta views per rule.
//! Unchanged listeners retain their live streams. Tunnel-policy generations
//! keep in-flight tunnel connections on their own immutable
//! generation (see `runtime::policy`).
//!
//! The tunnel factory supplies owned transport/DNS pairs. Each verified generation
//! closes old admissions before async engine reconciliation; terminated flows and
//! shared socket limits survive individual listener and server replacements.

mod apply;
pub mod compile;
pub mod config;
pub(crate) mod diagwire;
mod flush;
mod lifetime;
mod persistence;
pub mod policy;
mod rates;
mod reconcile;
mod route;
mod signed;
mod status;
mod tunnel;

use std::collections::HashMap;
use std::fmt;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relvo_core::dns::DnsResolver;
use relvo_core::engine::RuleManager;
use relvo_core::metrics::RuleMetrics;

use relvo_core::tunnel_server::TunnelServerModule;
use relvo_core::tunnel_server::diagnostic::ConnectedLeg;
use relvo_core::{CoreError, ResolvedHop, RouteDecision};

use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{ControlEnvelope, ResumeCheck};

use relvo_crypto::crl::CrlVerifier;
use relvo_crypto::ed25519::VerifyingKey;
use relvo_sys_io::PipePool;
use relvo_transport::TunnelEndpoint;
use relvo_transport::registry::TransportRegistry;
use uuid::Uuid;

use crate::diag::{DiagJobs, DiagSink, DiagState, DialLeg};
use crate::snapshot::{Snapshot, SnapshotStore, VerifyOptions};
use crate::telemetry::{RuleMetricsRegistry, SystemCollector, TrafficSampler};
use crate::wal::TrafficWal;

pub use apply::RuntimeApplyReport;
pub(crate) use apply::delta_touched_ids;
pub use compile::{CompileStatus, RuleCompileOutcome};
pub use config::{
    EnvelopeSink, GrantAccess, GrantAuthorization, GrantFactory, GrantProvider, LinkState,
    RuntimeConfig, RuntimeError,
};
pub use policy::SnapshotTunnelPolicy;
pub(crate) use status::DeltaReports;

const MANAGER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Factory for fresh owned `(TransportRegistry, DnsResolver)` pairs,
/// retained at tunnel install so generation rotation can rebuild the
/// `TunnelServerModule` (core needs owned instances per module).
pub type TunnelFactory = Arc<dyn Fn() -> Option<(TransportRegistry, DnsResolver)> + Send + Sync>;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlushOutcome {
    pub report_seq_id: Option<u64>,
    pub sent: bool,
    pub deferred: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaHintOutcome {
    pub accepted: bool,
    pub budget_state: i32,
}

pub struct AgentRuntime {
    config: RuntimeConfig,
    store: Arc<SnapshotStore>,
    crl_verifier: Arc<CrlVerifier>,
    wal: Arc<TrafficWal>,
    sampler: Arc<TrafficSampler>,
    registry: Arc<RuleMetricsRegistry>,
    system: Arc<SystemCollector>,
    rates: rates::Rates,
    diag_state: Arc<DiagState>,
    pub(crate) probes: Arc<diagwire::Probes>,
    link: Arc<LinkState>,
    sink: Arc<EnvelopeSink>,
    transports: Arc<TransportRegistry>,
    dns: Arc<DnsResolver>,
    pipes: Arc<PipePool>,
    manager: Option<RuleManager>,
    /// Compiled rules keyed by exact policy content apart from the row revision.
    rule_cache: compile::RuleCache,
    /// Across trust epochs no old session or cached rule survives.
    manager_epoch: Option<String>,
    tunnel_lifetime: lifetime::Lifetime,
    tunnel_server: Option<TunnelServerModule>,
    tunnel_policy: Option<Arc<SnapshotTunnelPolicy>>,
    tunnel_factory: Option<TunnelFactory>,
    tunnel_stale: AtomicBool,
    persistence: persistence::Persistence,
    retry_snapshot: bool,
    next_snapshot_request: Option<tokio::time::Instant>,
    quota_hints: Mutex<HashMap<String, (u64, i32)>>,
    early_flush: AtomicBool,
    reporting: Mutex<flush::cadence::Cadence>,
    delivery: Mutex<flush::delivery::Window>,
    traffic_sender: Box<dyn Fn(ControlEnvelope) -> bool + Send + Sync>,
    flush_lock: tokio::sync::Mutex<()>,
    reconcile_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    last_outcomes: Mutex<Option<(String, u64, Vec<RuleCompileOutcome>)>>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "summary-only debug; fields are heavy/secret-bearing"
)]
impl std::fmt::Debug for AgentRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentRuntime")
            .field("node_id", &self.config.node_id)
            .field("has_snapshot", &self.store.current().is_some())
            .field("manager_installed", &self.manager.is_some())
            .finish()
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Canonical per-rule metrics arc over explicit owners (diag arc
/// adopted into the registry). Free-function form so reconcile can
/// capture cloned `Arc` owners while mutably borrowing the rule
/// cache for an incremental compile.
fn metrics_arc(
    diag_state: &DiagState,
    registry: &RuleMetricsRegistry,
    rule_id: Uuid,
) -> Arc<RuleMetrics> {
    registry.resolve(diag_state, rule_id)
}

impl AgentRuntime {
    /// Assemble the runtime around injected conn seams. Opens the WAL
    /// and replays the persisted snapshot log (fail-closed on corrupt
    /// complete frames); call [`Self::start`] to bind the engine.
    pub fn new(
        config: RuntimeConfig,
        transports: Arc<TransportRegistry>,
        dns: Arc<DnsResolver>,
        pipes: Arc<PipePool>,
        sink: Arc<EnvelopeSink>,
        link: Arc<LinkState>,
    ) -> Result<Self, RuntimeError> {
        Self::with_diag_state(
            config,
            transports,
            dns,
            pipes,
            sink,
            link,
            Arc::new(DiagState::new()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_diag_state(
        mut config: RuntimeConfig,
        transports: Arc<TransportRegistry>,
        dns: Arc<DnsResolver>,
        pipes: Arc<PipePool>,
        sink: Arc<EnvelopeSink>,
        link: Arc<LinkState>,
        diag_state: Arc<DiagState>,
    ) -> Result<Self, RuntimeError> {
        // The authenticated resume offer and both live and WAL verification
        // use the same built-in UDP frame capability.
        config
            .known_extensions
            .insert(relvo_proto::SIGNED_UDP_MUX_CAPABILITY.to_owned());
        config.register_transports(&transports);
        let rule_cache = compile::RuleCache::from_config(&mut config);
        let wal = Arc::new(TrafficWal::open(config.wal_path(), config.wal_config)?);
        let store = SnapshotStore::with_persist_path(
            config.panel_verifying_key,
            VerifyOptions {
                known_extensions: config.known_extensions.clone(),
                ..VerifyOptions::default()
            },
            config.snapshot_path(),
        );
        let crl_verifier = config
            .crl_verifier
            .clone()
            .unwrap_or_else(|| Arc::new(CrlVerifier::new(config.panel_verifying_key)));
        store.load_persisted()?;
        let store = Arc::new(store);
        let registry = Arc::new(RuleMetricsRegistry::new());
        let diag_for_sampler = diag_state.clone();
        let registry_for_sampler = registry.clone();
        let sampler_resolver: crate::telemetry::MetricsResolver =
            Arc::new(move |rule_id| registry_for_sampler.resolve(&diag_for_sampler, rule_id));
        let sampler = Arc::new(TrafficSampler::with_resolver(
            config.node_id,
            registry.clone(),
            sampler_resolver,
        ));
        let traffic_sink = sink.clone();
        Ok(Self {
            system: Arc::new(SystemCollector::new(config.agent_version.clone())),
            rates: rates::Rates::default(),
            tunnel_lifetime: lifetime::Lifetime::new(config.tunnel_max_connections),
            config,
            store,
            crl_verifier,
            wal,
            sampler,
            registry,
            diag_state,
            probes: Arc::default(),
            link,
            sink,
            transports,
            dns,
            pipes,
            manager: None,
            rule_cache,
            manager_epoch: None,
            tunnel_server: None,
            tunnel_policy: None,
            tunnel_factory: None,
            tunnel_stale: AtomicBool::new(false),
            persistence: persistence::Persistence::default(),
            retry_snapshot: false,
            next_snapshot_request: None,
            quota_hints: Mutex::new(HashMap::new()),
            early_flush: AtomicBool::new(false),
            reporting: Mutex::default(),
            delivery: Mutex::default(),
            traffic_sender: Box::new(move |envelope| {
                traffic_sink(envelope);
                true
            }),
            flush_lock: tokio::sync::Mutex::new(()),
            reconcile_hook: Mutex::new(None),
            last_outcomes: Mutex::new(None),
        })
    }

    #[must_use]
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    #[must_use]
    pub fn store(&self) -> &Arc<SnapshotStore> {
        &self.store
    }

    /// The one shared CRL verifier (empty snapshot at construction;
    /// wire CRLs install via `conn::crl_apply`).
    ///
    /// The runtime uses core `TunnelPolicy` implementations. The supervisor
    /// and CLI construct `MtlsPeerPolicy` at their dial sites. Each site
    /// must pass this exact `Arc` —
    /// `MtlsPeerPolicy::new(runtime.crl_verifier())` — so wire-CRL
    /// installs and mTLS handshake revocation checks observe the
    /// same snapshot. A policy built on a second verifier would
    /// silently never see applied CRLs.
    #[must_use]
    pub fn crl_verifier(&self) -> Arc<CrlVerifier> {
        self.crl_verifier.clone()
    }

    /// Rotate the live panel verifying key everywhere this runtime
    /// verifies panel signatures: the snapshot store and the CRL
    /// verifier's snapshot-form key. (The wire-CRL path always
    /// verifies under the explicitly passed trusted key.) The
    /// construction-time copy in `RuntimeConfig` is not mutated;
    /// persistence of the adopted key across restarts is the
    /// supervisor's wiring (re-seed config / re-call this setter).
    pub fn set_panel_verify_key(&self, key: VerifyingKey) {
        self.store.set_verify_key(key);
        self.crl_verifier.set_panel_key(key);
    }

    #[must_use]
    pub fn wal(&self) -> &Arc<TrafficWal> {
        &self.wal
    }

    #[must_use]
    pub fn sampler(&self) -> &Arc<TrafficSampler> {
        &self.sampler
    }

    #[must_use]
    pub fn registry(&self) -> &Arc<RuleMetricsRegistry> {
        &self.registry
    }

    #[must_use]
    pub fn diag_state(&self) -> &Arc<DiagState> {
        &self.diag_state
    }

    #[must_use]
    pub fn link(&self) -> &Arc<LinkState> {
        &self.link
    }

    #[must_use]
    pub fn dns(&self) -> &Arc<DnsResolver> {
        &self.dns
    }

    #[must_use]
    pub fn transports(&self) -> &Arc<TransportRegistry> {
        &self.transports
    }

    #[must_use]
    pub fn current_snapshot(&self) -> Option<Arc<Snapshot>> {
        self.store.current()
    }

    /// Canonical per-rule metrics arc: the `DiagState` arc adopted into
    /// the registry, so engine ingress counting, diag serving, and the
    /// telemetry sampler all observe the same counters.
    #[must_use]
    pub fn metrics_for(&self, rule_id: Uuid) -> Arc<RuleMetrics> {
        metrics_arc(&self.diag_state, &self.registry, rule_id)
    }

    #[must_use]
    pub fn resume_check(&self, crl_version: u64) -> ResumeCheck {
        self.store.current().map_or_else(
            || ResumeCheck {
                protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                crl_version,
                ..Default::default()
            },
            |snapshot| snapshot.resume_check(crl_version),
        )
    }

    #[must_use]
    pub fn route_decision(&self, rule_id: Uuid) -> Option<RouteDecision> {
        let snapshot = self.store.current()?;
        let spec = snapshot.rules.get(&rule_id)?;
        // Diagnostic lookups cannot reuse a forwarding credential.
        if spec
            .pro_extensions
            .contains_key(relvo_proto::SIGNED_GRANT_CAPABILITY)
        {
            return None;
        }
        route::build_route_decision(spec).ok()
    }

    fn envelope(payload: Payload) -> ControlEnvelope {
        ControlEnvelope {
            msg_id: Uuid::new_v4().to_string(),
            sent_at_unix: now_unix(),
            payload: Some(payload),
            ..Default::default()
        }
    }

    /// Production diag dialer over the shared registry: node-bound
    /// `connect_hop` for authenticated hops, plain connect only for nil
    /// (raw/CDN) hops where diag serving later fails closed anyway.
    #[must_use]
    pub fn diag_dialer(&self) -> Arc<DialLeg> {
        let registry = self.transports.clone();
        Arc::new(move |hop: ResolvedHop| {
            let registry = registry.clone();
            Box::pin(async move {
                let endpoint = TunnelEndpoint {
                    scheme: hop.scheme.clone(),
                    endpoint: hop.endpoint.clone(),
                    via_endpoint: hop.via_endpoint.clone(),
                    server_name: hop.server_name.clone(),
                    pinned_spki_sha256: hop.pinned_spki_sha256.clone(),
                    auth_credential: hop.tunnel_credential.clone(),
                    pro_extensions: hop.pro_extensions.clone(),
                };
                let leg = if hop.node_id == Uuid::nil() {
                    ConnectedLeg::connect(&registry, &endpoint, None).await
                } else {
                    ConnectedLeg::connect_hop(&registry, &endpoint, hop.node_id).await
                };
                leg.map_err(CoreError::from)
            })
        })
    }

    /// Diag job executor over this node's shared `DiagState`.
    #[must_use]
    pub fn diag_jobs(&self, sink: Arc<DiagSink>) -> DiagJobs {
        DiagJobs::new(self.diag_state.clone(), sink, self.diag_dialer())
    }
}
