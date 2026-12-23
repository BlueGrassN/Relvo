//! Production supervisor assembly (`P0-1`): the `relvo-agent` binary
//! data plane.
//!
//! [`run`] owns the single `AgentRuntime` in one task and drives it
//! from bridge events (see `conn::bridge`, declared below via
//! `#[path]` because `conn.rs` is outside this slice's allowlist):
//! verified snapshots/deltas apply and ACK via the outbound sink,
//! traffic ACKs/quota hints/CRL updates land on the runtime, diag
//! payloads spawn jobs, and tickers flush traffic, send metrics, and
//! compact the WAL. The connection loop runs in its own task and
//! talks to this task only through the bounded bridge queue and the
//! late-bound outbound sink — no lock is ever held across `.await`,
//! and the runtime is never shared behind a `Mutex`.
//!
//! Resume state: `ControlLoop::new` requires a `ResumeStateProvider`
//! at construction, but the snapshot it must report is owned by this
//! task. The provider therefore reads a small shared cell
//! ([`ResumeCell`]) that this task updates after every applied
//! generation and CRL update; each access clones under a short-lived
//! synchronous lock that is never held across an await point.
//!
//! Panel key: the runtime's snapshot verifier and the CRL applier
//! need a pinned panel Ed25519 key. [`run`] takes it from
//! `agent_config.panel_public_key_hex` (fail-closed when absent —
//! an AuthResult-adopted key is only re-asserted into the runtime
//! via `set_panel_verify_key` once the supervisor's adopted-key cell
//! holds one, e.g. a future `AuthResult` forward; the connection loop
//! itself does not forward `AuthResult` and `LinkState` carries no key).

#[path = "conn/bridge.rs"]
pub mod bridge;

mod assembly;
mod cert;
mod diag;
pub use diag::dispatch_echo;
mod drive;
mod events;
mod rotation;
mod tunnel;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relvo_core::dns::DnsResolver;
use relvo_crypto::ed25519::VerifyingKey;
use tracing::{error, info, warn};

use crate::config::AgentConfig;
use crate::conn::{ConnConfig, ControlLoop, ResumeState, now_unix};
use crate::diag::DiagSink;
use crate::enroll::EnrolledIdentity;
use crate::proxy_dial::{
    ControlDialer, DEFAULT_DIAL_TIMEOUT, Endpoint, TcpControlDialer, WssControlDialer,
};
use crate::runtime::{
    AgentRuntime, EnvelopeSink, GrantFactory, LinkState, RuntimeConfig, TunnelFactory,
};

use assembly::{CellResumeProvider, ResumeCell, prepare_registry, wrap_tunnel_factory};
use events::parse_panel_key_hex;

pub use assembly::{LateBoundSink, SupervisorConfig, SupervisorError};
pub use bridge::{BRIDGE_CAPACITY, BridgeEvent, BridgeHandler};

/// In-flight cert-renewal wait bound: a request with no response
/// within this window clears the flag and retries next tick.
const CERT_RENEW_INFLIGHT_TIMEOUT_SECS: i64 = 600;
/// Supervisor loop state: everything the single driving task owns.
struct State {
    runtime: AgentRuntime,
    link: Arc<LinkState>,
    late_sink: Arc<LateBoundSink>,
    diag_sink: Arc<DiagSink>,
    resume: Arc<ResumeCell>,
    adopted_key: Arc<Mutex<Option<VerifyingKey>>>,
    max_offline_secs: Option<u64>,
    identity: Arc<EnrolledIdentity>,
    agent_config: AgentConfig,
    base_dir: PathBuf,
    cert_inflight: Option<String>,
    rotation_request: Option<String>,
    cert_sent_at: i64,
    cert_retry_after: i64,
    offline_cap_warned: bool,
    tunnel_factory: TunnelFactory,
    tunnel_tasks: tunnel::Tasks,
    reports: Arc<crate::conn::status::Reports>,
    tunnel_recovery: tunnel::RecoveryReports,
    endpoints_path: PathBuf,
    config_path: Option<PathBuf>,
}

/// Assemble and run the full agent data plane until SIGINT/SIGTERM
/// (or a fatal control-loop failure). Graceful shutdown stops the
/// connection loop, drops tunnel listeners, force-flushes traffic
/// into the WAL, and shuts the runtime down.
pub async fn run(cfg: SupervisorConfig) -> Result<(), SupervisorError> {
    run_inner(cfg, None).await
}

/// Run with an implementation of the signed peer-grant extension. The
/// supervisor installs it before opening or replaying the snapshot store.
pub async fn run_with_grant_factory(
    cfg: SupervisorConfig,
    factory: Arc<GrantFactory>,
) -> Result<(), SupervisorError> {
    run_inner(cfg, Some(factory)).await
}

#[allow(
    clippy::too_many_lines,
    reason = "single assembly + supervision loop sequence"
)]
async fn run_inner(
    cfg: SupervisorConfig,
    grant_factory: Option<Arc<GrantFactory>>,
) -> Result<(), SupervisorError> {
    let SupervisorConfig {
        agent_config,
        identity,
        transports,
        pipes,
        tunnel_factory,
        config_path,
        known_extensions,
        selector_factory,
        crl_verifier,
    } = cfg;

    // Panel key (fail-closed): snapshot verification and CRL applies
    // both need the pinned key before anything connects.
    let panel_key = agent_config
        .panel_public_key_hex
        .as_deref()
        .and_then(parse_panel_key_hex)
        .ok_or(SupervisorError::MissingPanelKey)?;

    // Endpoints: operator config wins; the enroll-persisted list is
    // the fallback. Empty is a hard configuration error, not a
    // silent no-connect.
    let raw_endpoints: Vec<String> = if agent_config.agent_endpoints.is_empty() {
        identity.agent_endpoints.clone()
    } else {
        agent_config.agent_endpoints.clone()
    };
    let mut endpoints = Vec::with_capacity(raw_endpoints.len());
    for raw in &raw_endpoints {
        endpoints.push(
            Endpoint::parse(raw).map_err(|_| SupervisorError::InvalidConfig("agent_endpoints"))?,
        );
    }
    if endpoints.is_empty() {
        return Err(SupervisorError::InvalidConfig("agent_endpoints empty"));
    }
    let pins = agent_config
        .spki_pins()
        .map_err(|_| SupervisorError::InvalidConfig("panel_spki_pins"))?;
    let pins_hex = agent_config.panel_spki_pins.clone();

    // Late-bound outbound sink shared by runtime and diag jobs.
    let late_sink = Arc::new(LateBoundSink::new());
    *identity
        .reports
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::downgrade(&late_sink);
    let late_for_diag = late_sink.clone();
    let diag_sink: Arc<DiagSink> = Arc::new(move |envelope| late_for_diag.send(envelope));
    let late_for_runtime = late_sink.clone();
    let sink: Arc<EnvelopeSink> = Arc::new(move |envelope| late_for_runtime.send(envelope));

    let link = Arc::new(LinkState::new());
    let dns = Arc::new(DnsResolver::deferred_system());
    // Absolute state_dir is the caller's contract (main resolves it
    // against the config file directory); state_dir_path(".") keeps
    // an absolute value untouched.
    let state_dir = agent_config.identity.state_dir_path(Path::new("."));
    let endpoints_epoch_path = state_dir.join("endpoints-epoch.txt");
    let endpoints_path = agent_config.identity.endpoints_path(Path::new("."));
    let transports = Arc::new(prepare_registry(&transports));
    let tunnel_factory = wrap_tunnel_factory(tunnel_factory);
    let crl_wire_path = state_dir.join("crl-wire.json");
    let mut runtime_config = RuntimeConfig::new(identity.node_id, panel_key, state_dir);
    runtime_config.tunnel_listens = crate::config::tunnel::listeners(&agent_config.tunnel_listens)
        .map_err(|_| SupervisorError::InvalidConfig("tunnel_listens"))?;
    let memory = relvo_sys_io::memory::current().budget();
    runtime_config.socket_buffer_bytes = memory.socket_buffer_bytes;
    runtime_config.udp_workers = memory.udp_workers;
    runtime_config.automatic_udp_queues = memory.socket_buffer_bytes.is_none();
    runtime_config.max_offline_secs = agent_config.max_offline_secs;
    runtime_config.tunnel_max_connections = agent_config.tunnel_max_connections;
    info!(
        tunnel_max_connections = runtime_config.tunnel_max_connections,
        "configured node tunnel concurrency cap"
    );
    runtime_config.source_audit =
        crate::source_audit::start(identity.node_id, agent_config.source_audit.as_ref())?;
    runtime_config.agent_version = agent_config.version().to_owned();
    runtime_config.known_extensions = known_extensions.into_iter().collect();
    runtime_config.diagnostic_members = identity.diagnostic_members.get().cloned();
    if let Some(provider) = identity.flow.get() {
        let key = provider.capability();
        let sender = late_sink.clone();
        provider.connect(Arc::new(move |id, data| {
            sender.try_send(relvo_proto::v1::ControlEnvelope {
                msg_id: id.to_string(),
                sent_at_unix: now_unix(),
                pro_extensions: [(key.to_owned(), data)].into(),
                ..Default::default()
            })
        }));
        runtime_config.flow = Some(provider.clone());
    }
    if let Some(provider) = identity.inspection.get() {
        let key = provider.capability();
        let sender = late_sink.clone();
        provider.connect(Arc::new(move |id, data| {
            sender.try_send(relvo_proto::v1::ControlEnvelope {
                msg_id: id.to_string(),
                sent_at_unix: now_unix(),
                pro_extensions: [(key.to_owned(), data)].into(),
                ..Default::default()
            })
        }));
        runtime_config.inspection = Some(provider.clone());
    }
    runtime_config.selector_factory = selector_factory;
    runtime_config.grant_factory = grant_factory;
    runtime_config.crl_verifier = Some(crl_verifier.clone());
    let mut runtime =
        AgentRuntime::new(runtime_config, transports, dns, pipes, sink, link.clone())?;
    let traffic_sink = late_sink.clone();
    runtime.set_traffic_sender(move |envelope| traffic_sink.try_send(envelope));
    let replayed = runtime.current_snapshot().is_some();
    let mut startup_ready = match std::fs::symlink_metadata(runtime.config().snapshot_path()) {
        Ok(metadata) => metadata.is_file() && metadata.len() > 0 && replayed,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound && !replayed,
    };
    for outcome in runtime.start().await? {
        if let crate::runtime::CompileStatus::Failed(message) = outcome.status {
            startup_ready = false;
            warn!(rule_id = %outcome.rule_id, %message, "persisted rule not serving on startup");
        }
    }

    // Boot seeding BEFORE the control loop runs: install the last
    // persisted wire CRL into the shared verifier so the first
    // wss handshake can be revocation-checked. Corrupt/expired
    // state logs loudly and starts empty (the bounded control
    // exemption covers that first dial only; tunnel policies
    // stay fail-closed).
    let crl_target = Arc::new(crate::conn::crl_apply::CrlApplyTarget::new(
        crl_verifier.clone(),
    ));
    match crl_target.seed(&crl_wire_path, &panel_key) {
        Ok(Some(version)) => {
            info!(version, "seeded CRL verifier from persisted wire snapshot");
        }
        Ok(None) => {
            info!("no persisted wire CRL snapshot; verifier starts unseeded");
        }
        Err(seed_error) => {
            startup_ready = false;
            error!(
                error = %seed_error,
                "persisted wire CRL snapshot unusable; starting with empty CRL verifier"
            );
        }
    }

    // Resume cell seeded from the persisted snapshot (if any).
    let resume = Arc::new(ResumeCell::new(runtime.current_snapshot().map_or_else(
        ResumeState::default,
        |generation| ResumeState {
            cluster_epoch: generation.cluster_epoch.clone(),
            config_version: generation.config_version,
            // A startup bind failure invalidates the previous process's
            // positive status. Request a signed replay even at equal version.
            snapshot_hash: if startup_ready {
                generation.snapshot_hash.to_vec()
            } else {
                Vec::new()
            },
            crl_version: crl_verifier.current_version(),
        },
    )));

    // Tunnel server for relay hops; direct rules work even if the
    // factory cannot mint an initial pair (loud warning, no fake).
    if runtime
        .install_tunnel_server_with_factory(tunnel_factory.clone())
        .is_none()
    {
        warn!(
            "tunnel factory could not mint an initial registry/DNS pair; tunnel listeners unavailable"
        );
    }

    let policy = Arc::new(identity.peer_policy(crl_verifier.clone()));
    // Bounded unseeded exemption for the CONTROL dialer only: a
    // fresh agent has no CRL snapshot yet and the wire CRL that
    // would seed one cannot arrive before the first wss dial.
    // Chain/name/expiry/SPKI-pin checks are unchanged; the first
    // installed snapshot ends the exemption. Tunnel/factory
    // policies NEVER set this (fail-closed empty). Warn once.
    policy.set_allow_unseeded_crl(true);
    {
        let warned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        policy.set_unseeded_exemption_hook(Arc::new(move || {
            if !warned.swap(true, std::sync::atomic::Ordering::SeqCst) {
                warn!(
                    "control handshake proceeded without a seeded CRL snapshot \
                     (unseeded exemption, first boot); chain and SPKI pin still enforced"
                );
            }
        }));
    }
    let tcp = match &agent_config.control_proxy {
        Some(proxy) => TcpControlDialer::via_proxy(Arc::new(proxy.clone()), DEFAULT_DIAL_TIMEOUT),
        None => TcpControlDialer::direct(),
    };
    let dialer: Arc<dyn ControlDialer> =
        Arc::new(WssControlDialer::new(policy.clone(), identity.clone(), tcp));

    let (mut handler, bridge_rx) = BridgeHandler::channel(BRIDGE_CAPACITY);
    let local = identity.clone();
    let cap = agent_config.max_offline_secs;
    handler.on_link = Some(Arc::new(move |online| {
        local
            .connectivity
            .set_connected(online, cap, local.expires_at_unix());
    }));
    let conn_config = ConnConfig {
        heartbeat_interval: Some(Duration::from_secs(30)),
        agent_version: agent_config.version().to_owned(),
        ..ConnConfig::default()
    };
    let cluster_epoch = resume.cluster_epoch();
    let mut control = ControlLoop::new(
        identity.clone(),
        conn_config,
        dialer,
        Arc::new(handler),
        Arc::new(CellResumeProvider {
            cell: resume.clone(),
            crl_verifier: crl_verifier.clone(),
        }),
        endpoints,
        pins,
        pins_hex,
        Some(panel_key),
        cluster_epoch,
    );
    if !runtime
        .config()
        .known_extensions
        .contains(relvo_proto::SIGNED_PEER_CAPABILITY)
    {
        control.probes = Some(runtime.probes.clone());
    }
    let control = Arc::new(control);
    // Wire-CRL sink + persisted endpoints-epoch guard (audit-auth
    // contract): without the target the loop drops wire CRLs loudly;
    // without the epoch-state path the endpoints replay guard is
    // memory-only across restarts (corrupt state fails closed).
    crl_target.set_wire_persist_path(crl_wire_path.clone());
    control.set_crl_target(crl_target);
    control
        .set_endpoints_epoch_state(endpoints_epoch_path)
        .await?;
    let control_link = control.link();
    late_sink.set(control_link.sender());

    let adopted_key = Arc::new(Mutex::new(Some(panel_key)));
    let mut state = State {
        runtime,
        link,
        late_sink,
        diag_sink,
        resume,
        adopted_key,
        max_offline_secs: agent_config.max_offline_secs,
        identity,
        agent_config: agent_config.clone(),
        base_dir: PathBuf::from("."),
        cert_inflight: None,
        rotation_request: None,
        cert_sent_at: 0,
        cert_retry_after: 0,
        offline_cap_warned: false,
        tunnel_factory,
        tunnel_tasks: tunnel::Tasks::new(),
        reports: control.reports.clone(),
        tunnel_recovery: tunnel::RecoveryReports::default(),
        endpoints_path,
        config_path,
    };
    if state.runtime.config().tunnel_listens.is_empty() {
        info!("no tunnel_listens configured; inbound tunnels disabled");
    }
    match tunnel::spawn_listeners(&state.runtime, &state.tunnel_tasks).await {
        Ok(tasks) => state.tunnel_tasks = tasks,
        Err(error) => {
            if let Err(shutdown) = state.runtime.shutdown_and_flush().await {
                tracing::error!(%shutdown, "failed to flush after listener startup error");
            }
            return Err(error.into());
        }
    }

    Box::pin(drive::run(
        state,
        control,
        bridge_rx,
        startup_ready,
        replayed,
    ))
    .await
}
