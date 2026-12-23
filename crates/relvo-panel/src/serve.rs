//! The shared panel server loads configuration, assembles services,
//! runs bootstrap, and starts background tasks for billing, lifecycle
//! sweeps, and scheduled backups. It then accepts connections and drains
//! them on shutdown. The CLI in `main.rs` and downstream editions call
//! [`run_serve`] to use this lifecycle.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

mod alert_delivery;
mod control;
mod quota_alerts;
mod shutdown;
pub mod startup;
#[path = "serve/tls.rs"]
mod tls;
pub use tls::{
    PreparedTls, prepare_tls, provision_dedicated, resolve_tls_config,
    resolve_tls_config_with_binding,
};
use tracing_subscriber::EnvFilter;

use relvo_panel_core::security::notify::{
    AlertEvent, DeliveredChannels, Notifier, alert_event_from_panel,
};
use relvo_panel_core::security::notify_config::AlertConfig;
use relvo_panel_core::security::settings::SecuritySettingsService;
use relvo_panel_core::services::lifecycle::LifecycleService;
use relvo_panel_core::services::rollup::RollupService;
use relvo_panel_core::traits::PanelEvent;

use crate::assemble::{self, assemble, bootstrap_admin, read_init_token};
use crate::config::Config;
use crate::{acme, assets, pkg_cache, router, server};

/// Billing drain deadline on shutdown.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);

/// Hard bound on the graceful serve drain. SSE forwarders end on
/// the shutdown watch (belt 1); this timeout is belt 2 — past it,
/// the serve future is dropped and teardown (abort + billing
/// drain) proceeds regardless of any lingering connection.
const SERVE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

pub fn init_tracing(filter: &str) -> anyhow::Result<()> {
    let env_filter = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init()
        .map_err(|_| anyhow::anyhow!("tracing subscriber is already initialized"))?;
    Ok(())
}

/// `serve` subcommand body: config → assembly → bootstrap →
/// background tasks → accept loop → graceful drain.
fn prepare_acme_and_epoch(
    assembled: &crate::assemble::Assembled,
    config: &Config,
    secret_dir: &Path,
) -> anyhow::Result<PathBuf> {
    // Persist/restore the EndpointsUpdate sequence counter
    // (append-only store beside the CA master key): agents reject
    // epochs <= their last persisted value, so a restart reset
    // would strand the fleet.
    assembled
        .hub
        .set_endpoints_epoch_store(secret_dir.join("endpoints-epoch.log"));
    // ACME validation/preparation (see acme.rs): resolve the cert
    // dir now; provisioning runs below once the challenge store
    // exists, fail-closed before the real serve binds TLS.
    let acme_cert_dir = secret_dir.join("acme");
    acme::prepare(&config.acme, &acme_cert_dir)
}

fn load_serve_config(config_path: Option<&Path>) -> anyhow::Result<Config> {
    let config = load_config(config_path)?;
    crate::embedded_agents::validate()?;
    Ok(config)
}

pub async fn run_serve(
    config_path: Option<&Path>,
    init_token_file: Option<PathBuf>,
    bootstrap_email_override: Option<String>,
) -> anyhow::Result<()> {
    let config = load_serve_config(config_path)?;
    init_tracing(&config.effective_log_filter())?;
    relvo_sys_io::ignore_sigpipe()?;
    match relvo_sys_io::raise_nofile_limit(65_536) {
        Ok(status) => {
            tracing::info!(
                soft = status.soft,
                hard = status.hard,
                "file descriptor limits"
            );
        }
        Err(err) => tracing::warn!(error = %err, "could not raise nofile limit; continuing"),
    }

    // Ensure parent directories for the database + secret dir exist
    // before connect/create calls (sqlite create_if_missing still
    // needs the directory itself).
    ensure_parent_dir(&config.database_url())?;
    let secret_dir = config.effective_secret_dir();
    std::fs::create_dir_all(&secret_dir).map_err(|err| {
        anyhow::anyhow!("cannot create secret dir {}: {err}", secret_dir.display())
    })?;

    let assembled = assemble(
        &config.database_url(),
        &config.secret_base_path,
        &config.panel_domain,
        &config.effective_agent_endpoints(),
        &secret_dir,
    )
    .await?;
    let state = assembled.state.clone();
    let cert_dir = prepare_acme_and_epoch(&assembled, &config, &secret_dir)?;

    // First-run bootstrap (prints the generated password once).
    let init_token = match &init_token_file {
        Some(path) => Some(read_init_token(path)?),
        None => None,
    };
    let admin_email = bootstrap_email_override
        .as_deref()
        .unwrap_or(&config.admin_email);
    bootstrap_admin(&state, admin_email, init_token.as_ref()).await?;

    let public_base = compute_public_base(&config);
    let pkg = Arc::new(pkg_cache::PkgCacheConfig {
        dir: config.pkg_cache_dir.clone(),
        upstream_url: config.pkg_upstream_url.clone(),
        upstream_pins: config.pkg_upstream_sha256.clone(),
        public_base,
    });
    let challenges = Arc::new(acme::ChallengeStore::new());
    let embedded_assets = Arc::new(assets::AssetSource::Embed);
    let (shutdown_tx, shutdown_rx) = server::shutdown_channel();
    let router = router::build_router(
        state.clone(),
        assembled.hub.clone(),
        &embedded_assets,
        &pkg,
        challenges.clone(),
        shutdown_rx.clone(),
    )
    .layer(config.alert_runtime());

    // TLS material: ACME (provisioned/renewed fail-closed) xor an
    // operator-configured cert pair (see `resolve_tls_config`).
    let tls_challenges = Arc::new(acme::ChallengeStore::new());
    let tls = prepare_tls(&config, &cert_dir, &tls_challenges, async { Ok(true) })
        .await?
        .with_private_control(&config, &state, &assembled.hub)
        .await?;

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|err| anyhow::anyhow!("cannot bind {}: {err}", config.listen))?;
    // Start long-lived tasks only after TLS preparation and bind succeed.
    // Background billing flusher + lifecycle sweep (60s cadence).
    let (flusher, sweep) = spawn_background_tasks(&assembled, &state);
    // Operator-alert subscriber (event_bus -> Notifier). Secrets
    // resolve from the environment by config-named variables.
    let alert_subscriber = spawn_alert_subscriber(
        &state,
        config.alert_tg_bot_token(),
        config.alert_webhook_secret(),
    );
    // Periodic RTT matrix sweep (300s cadence), own dispatcher
    // instance (see `spawn_matrix_sweep_task` for the limiter note).
    let matrix_sweep = spawn_matrix_sweep_task(&assembled);
    // The hub event pump delivers debounced `route.changed` events, quota
    // hints, and node state updates, including drain notifications, to agents.
    // The hub keeps the task handle for `stop_pump` during shutdown.
    assembled.hub.start_pump().await;

    let backup_scheduler = spawn_backup_scheduler(state.clone(), secret_dir.clone(), shutdown_rx);
    tracing::info!(
        listen = %config.listen,
        secret_base = %config.secret_base_path,
        tls = tls.is_native(),
        "relvo-panel serving"
    );
    let served = tls
        .serve(
            listener,
            server::with_external_tls_origin(&config, router),
            shutdown_tx,
            SERVE_DRAIN_TIMEOUT,
            || async { true },
        )
        .await;

    let shutdown = shutdown::stop(
        &assembled,
        flusher,
        [sweep, alert_subscriber, backup_scheduler, matrix_sweep],
        tokio::time::Instant::now() + SHUTDOWN_DRAIN,
    )
    .await;
    if let Err(error) = &shutdown {
        tracing::error!(%error, "panel shutdown incomplete");
    }
    served.and(shutdown)
}

/// Spawn the periodic RTT matrix sweep (300s cadence) feeding the
/// shared panel-wide segment recorder. The sweep keeps its OWN
/// diag limiter instance deliberately: it is system-initiated (nil
/// principal, no user principal cap applies), so it must neither
/// be starved by user diag traffic nor consume the shared user
/// global/per-subject permits the router wires; its concurrency
/// is separately bounded by the sweep's chunk cap.
#[must_use]
pub fn spawn_matrix_sweep_task(assembled: &assemble::Assembled) -> tokio::task::JoinHandle<()> {
    relvo_panel_core::routes::diag::spawn_matrix_sweep(
        assembled.hub.clone(),
        Arc::new(
            relvo_panel_core::routes::diag::HubDiagTaskDispatcher::new(assembled.hub.clone())
                .with_links(&assembled.state.diag_links),
        ),
    )
}

/// Background billing flusher + 60s lifecycle sweep handles.
/// Pass the first handle to `BillingService::shutdown_flusher` on exit.
#[must_use]
pub fn spawn_background_tasks(
    assembled: &assemble::Assembled,
    state: &relvo_panel_core::state::AppState,
) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let flusher = assembled.billing.spawn_flusher();
    let lifecycle = LifecycleService::from_state(state);
    let rollup = RollupService::new(state.db.clone());
    let interfaces = assembled.hub.interface_recorder(state.db.clone());
    let sweep = tokio::spawn(async move {
        let maintenance = async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(err) = lifecycle.run_sweep(chrono::Utc::now()).await {
                    tracing::warn!(error = %err, "lifecycle sweep failed");
                }
                // Run retention on the same 60s tick. Traffic deltas, batches, and
                // minute rollups expire after 7 days. Hourly rollups expire after 90 days.
                if let Err(err) = rollup.run_ttl_cleanup(chrono::Utc::now()).await {
                    tracing::warn!(error = %err, "traffic TTL cleanup failed");
                }
            }
        };
        tokio::join!(maintenance, interfaces);
    });
    (flusher, sweep)
}

/// Operator-alert subscriber: the production consumer of
/// `AppState.event_bus` alerts. For every
/// `alert_event_from_panel`-classified event it rebuilds the
/// [`AlertConfig`] from current DB settings plus the runtime
/// secrets resolved from the environment (config env-name fields,
/// see `config.rs`) and dispatches via [`Notifier`].
/// Settings are re-read per alert so admin changes apply without
/// a restart. Core alerts are durably queued by the bus before broadcast;
/// the worker reads due rows independently of slow network delivery.
/// Unknown embedding extensions retain their separate broadcast path.
/// Secrets are never logged (the notifier's own errors are
/// generic channel/status strings by design).
#[must_use]
pub fn spawn_alert_subscriber(
    state: &relvo_panel_core::state::AppState,
    tg_bot_token: Option<relvo_crypto::Zeroizing<String>>,
    webhook_secret: Option<relvo_crypto::Zeroizing<String>>,
) -> tokio::task::JoinHandle<()> {
    spawn_alert_subscriber_with_extension(state, tg_bot_token, webhook_secret, |_| None)
}

/// Extend the operator alert projection without adding a second subscriber
/// or changing channel configuration, retry behaviour or secret handling.
#[must_use]
pub fn spawn_alert_subscriber_with_extension(
    state: &relvo_panel_core::state::AppState,
    tg_bot_token: Option<relvo_crypto::Zeroizing<String>>,
    webhook_secret: Option<relvo_crypto::Zeroizing<String>>,
    extension: fn(&PanelEvent) -> Option<AlertEvent>,
) -> tokio::task::JoinHandle<()> {
    spawn_alert_subscriber_with(
        state.clone(),
        tg_bot_token,
        webhook_secret,
        Notifier::new,
        extension,
    )
}

fn spawn_alert_subscriber_with<F>(
    state: relvo_panel_core::state::AppState,
    tg_bot_token: Option<relvo_crypto::Zeroizing<String>>,
    webhook_secret: Option<relvo_crypto::Zeroizing<String>>,
    make_notifier: F,
    extension: fn(&PanelEvent) -> Option<AlertEvent>,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(AlertConfig) -> Result<Notifier, relvo_panel_core::error::ApiError>
        + Send
        + Sync
        + 'static,
{
    // Subscribe synchronously, before spawning: events published
    // in the gap (startup bursts) must not be missed.
    let mut rx = state.event_bus.subscribe();
    tokio::spawn(async move {
        let durable = alert_delivery::run(
            &state.db,
            &make_notifier,
            tg_bot_token.clone(),
            webhook_secret.clone(),
        );
        let extensions = async {
            let settings_service = SecuritySettingsService::new(state.db.clone());
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        if alert_event_from_panel(&event).is_some()
                            || event.event_type == "node_quota_restored"
                        {
                            continue;
                        }
                        let Some(alert) = extension(&event) else {
                            continue;
                        };
                        let settings = match settings_service.get().await {
                            Ok(settings) => settings,
                            Err(err) => {
                                tracing::warn!(error = %err, "alert settings load failed; alert skipped");
                                continue;
                            }
                        };
                        let config = AlertConfig::from_settings(
                            &settings,
                            tg_bot_token.clone(),
                            webhook_secret.clone(),
                        );
                        let mut delivered = DeliveredChannels::default();
                        if !config.tg_enabled && !config.webhook_enabled && !config.smtp_enabled {
                            continue;
                        }
                        match make_notifier(config) {
                            Ok(notifier) => {
                                let report =
                                    notifier.dispatch_pending(&alert, &mut delivered).await;
                                if !report.is_clean() {
                                    tracing::warn!(
                                        event_type = %alert.event_type,
                                        errors = ?report.errors,
                                        "alert dispatch reported channel failures"
                                    );
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    event_type = %alert.event_type,
                                    error = %err,
                                    "alert config invalid; alert skipped"
                                );
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            skipped,
                            "extension alert subscriber lagged; core alerts remain durable"
                        );
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        };
        tokio::join!(durable, extensions);
    })
}

/// Every 30 seconds, read the stored configuration's `updated_at` timestamp
/// (epoch milliseconds) without unsealing secrets. When a backup is due,
/// export it, push it to enabled sinks, and prune old backups.
/// The scheduler unseals secrets with Argon2id in `resolve_scheduler`
/// only when the peek changed (a config PUT), on first sight, or
/// when a run is due — an unchanged config that is not due (or
/// is idle with no stored passphrase) skips it entirely. On a
/// peek change the anchor is recomputed from the new interval
/// (`now + interval`, `run_on_start` honoured only when no run
/// was scheduled before), so a PUT never leaves a stale
/// `next_run` computed from the old cadence. Ends on the shared
/// shutdown watch (and is aborted on teardown like the sweep).
#[must_use]
pub fn spawn_backup_scheduler(
    state: relvo_panel_core::state::AppState,
    secret_dir: PathBuf,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(service) = state.backup_service.clone() else {
            return;
        };
        let backup_dir = secret_dir.join("backups");
        // Outer `None` = never peeked; inner value = last peek.
        let mut last_peek: Option<Option<i64>> = None;
        let mut next_run: Option<tokio::time::Instant> = None;
        // Last successful resolve found no stored passphrase.
        let mut idle = false;
        let mut config_failed = false;
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
            if *shutdown_rx.borrow() {
                break;
            }
            let Ok(peek) =
                relvo_panel_core::routes::backup::store::peek_scheduler_updated_at(&state.db).await
            else {
                config_failed = true;
                service
                    .scheduler_config_failed(state.event_bus.as_ref())
                    .await;
                continue;
            };
            let now = tokio::time::Instant::now();
            let changed = last_peek != Some(peek);
            if !changed && !config_failed {
                if idle {
                    continue;
                }
                if next_run.is_some_and(|at| now < at) {
                    // Unchanged and not due: skip the full
                    // resolve (and its Argon2id unseals) entirely.
                    continue;
                }
            }
            let Ok(resolved) = relvo_panel_core::routes::backup::resolve_scheduler(&state).await
            else {
                config_failed = true;
                service
                    .scheduler_config_failed(state.event_bus.as_ref())
                    .await;
                continue;
            };
            // Only a successful resolve advances the peek cache,
            // so a failed resolve retries on the next tick.
            if config_failed {
                service.scheduler_config_recovered();
                config_failed = false;
            }
            last_peek = Some(peek);
            let Some(resolved) = resolved else {
                idle = true;
                next_run = None;
                continue;
            };
            idle = false;
            let due = if changed {
                // Re-anchor on the new cadence (no stale
                // next_run from the previous interval);
                // run_on_start applies only when nothing was
                // scheduled before this config appeared.
                let had_anchor = next_run.is_some();
                next_run = Some(now + resolved.scheduler.interval);
                !had_anchor && resolved.scheduler.run_on_start
            } else {
                match next_run {
                    None => {
                        next_run = Some(now + resolved.scheduler.interval);
                        resolved.scheduler.run_on_start
                    }
                    Some(at) => now >= at,
                }
            };
            if !due {
                continue;
            }
            if next_run.is_some_and(|at| at <= now) {
                next_run = Some(now + resolved.scheduler.interval);
            }
            let scheduler = relvo_panel_core::backup::scheduler::BackupScheduler::new(
                service.clone(),
                resolved.scheduler.clone(),
                backup_dir.clone(),
                resolved.tg,
                resolved.s3,
                resolved.webdav,
            )
            .with_alerts(state.event_bus.clone());
            // run_once records the redacted status and alerts for both local
            // export errors and failed destinations in a successful export.
            let _ = scheduler.run_once(&resolved.passphrase).await;
        }
    })
}

/// Public base for the generated installer: explicit config
/// wins; otherwise derive scheme (https under TLS) + domain +
/// secret path. `PANEL_BASE` env in the script overrides both.
#[must_use]
pub fn compute_public_base(config: &Config) -> Option<String> {
    if let Some(base) = &config.public_base_url {
        return Some(base.trim_end_matches('/').to_owned());
    }
    let domain = config.panel_domain.trim().trim_end_matches('/');
    if domain.is_empty() {
        return None;
    }
    let scheme = if config.acme.enabled
        || config.tls_cert_path.is_some()
        || config.tls_termination == crate::config::TlsTermination::External
    {
        "https"
    } else {
        "http"
    };
    Some(format!("{scheme}://{domain}{}", config.secret_base_path))
}

/// Belt 2 of graceful shutdown: bound the drain *after* the
/// shutdown signal fires, never from startup. Belt 1 (in
/// `server::serve_http`) broadcasts the signal to long-lived
/// streams (SSE) and axum's graceful future; if the serve
/// future still has not returned `drain_timeout` after the
/// signal, it is dropped here and the caller proceeds to
/// abort + billing drain. The shutdown receiver is subscribed
/// **before** the sender moves into `serve_http` so no signal
/// can be missed.
pub async fn serve_bounded(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    drain_timeout: Duration,
) -> anyhow::Result<()> {
    serve_bounded_with_tls(
        listener,
        router,
        tls_config.map(server::tls_state::TlsSource::Static),
        shutdown_tx,
        drain_timeout,
    )
    .await
}

async fn serve_bounded_with_tls(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    tls: Option<server::tls_state::TlsSource>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    drain_timeout: Duration,
) -> anyhow::Result<()> {
    let mut shutdown_rx = shutdown_tx.subscribe();
    let mut serve_fut = Box::pin(server::serve_http_with_tls(
        listener,
        router,
        tls,
        shutdown_tx,
    ));
    tokio::select! {
        result = &mut serve_fut => result,
        () = async move {
            let _ = shutdown_rx.wait_for(|value| *value).await;
            tokio::time::sleep(drain_timeout).await;
        } => {
            tracing::warn!(
                bound_secs = drain_timeout.as_secs(),
                "graceful serve drain timed out after shutdown signal; forcing shutdown"
            );
            Ok(())
        }
    }
}

pub fn load_config(path: Option<&Path>) -> anyhow::Result<Config> {
    if let Some(path) = path {
        return Config::load(path);
    }
    let config = Config::default();
    config.validate()?;
    Ok(config)
}

/// Create the parent directory of a bare sqlite file path when the
/// URL names one (`sqlite://...` / `sqlite:...` forms pass through
/// untouched besides `:memory:`).
pub fn ensure_parent_dir(database_url: &str) -> anyhow::Result<()> {
    let Some(rest) = database_url.strip_prefix("sqlite://") else {
        return Ok(());
    };
    let file_part = rest.split('?').next().unwrap_or(rest);
    if file_part.is_empty() || file_part == ":memory:" {
        return Ok(());
    }
    let path = Path::new(file_part);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            anyhow::anyhow!("cannot create database dir {}: {err}", parent.display())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn installer_base_tracks_tls_mode_but_keeps_operator_override() {
        let mut config = Config {
            panel_domain: "panel.example.test".into(),
            secret_base_path: "/hidden".into(),
            ..Config::default()
        };
        assert_eq!(
            compute_public_base(&config).as_deref(),
            Some("http://panel.example.test/hidden")
        );
        config.acme.enabled = true;
        assert_eq!(
            compute_public_base(&config).as_deref(),
            Some("https://panel.example.test/hidden")
        );
        config.public_base_url = Some("https://front.example.test/custom/".into());
        assert_eq!(
            compute_public_base(&config).as_deref(),
            Some("https://front.example.test/custom")
        );
    }

    #[tokio::test]
    async fn no_tls_is_an_explicit_mode_not_an_error_fallback() {
        let mut config = Config::default();
        let dir = std::env::temp_dir().join(format!("relvo-no-cert-{}", uuid::Uuid::new_v4()));
        let challenges = Arc::new(acme::ChallengeStore::new());
        assert!(
            resolve_tls_config(&config, &dir, &challenges)
                .await
                .unwrap()
                .is_none()
        );
        config.tls_cert_path = Some(dir.join("cert.pem"));
        assert!(
            resolve_tls_config(&config, &dir, &challenges)
                .await
                .is_err()
        );
        config.tls_key_path = Some(dir.join("key.pem"));
        assert!(
            resolve_tls_config(&config, &dir, &challenges)
                .await
                .is_err()
        );
        config.acme.enabled = true;
        let err = resolve_tls_config(&config, &dir, &challenges)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not both"));
    }

    /// Subscriber wiring: a `quota_alert` published on the app
    /// event bus reaches the fake webhook transport (loopback
    /// factory flips only the test seam flag; production factory
    /// is `Notifier::new`).
    #[tokio::test]
    async fn alert_subscriber_dispatches_quota_alert_to_webhook() {
        check_webhook_delivery(false, "quota_alert").await;
    }

    #[tokio::test]
    async fn alert_subscriber_keeps_webhook_when_runtime_telegram_token_is_missing() {
        check_webhook_delivery(true, "quota_alert").await;
    }

    #[tokio::test]
    async fn alert_subscriber_dispatches_backup_failure_to_webhook() {
        check_webhook_delivery(false, "scheduled_backup_failed").await;
    }

    #[tokio::test]
    async fn alert_subscriber_dispatches_extension_to_webhook() {
        check_webhook_delivery(false, "example.event").await;
    }

    #[tokio::test]
    async fn alert_subscriber_sends_repeated_node_evaluations_only_once() {
        check_webhook_delivery(false, "node_quota_alert").await;
    }

    #[tokio::test]
    async fn alert_subscriber_keeps_successful_delivery_when_another_channel_fails() {
        check_webhook_delivery(true, "node_quota_alert").await;
    }

    fn example_alert(event: &PanelEvent) -> Option<AlertEvent> {
        (event.event_type == "example.event").then(|| AlertEvent {
            event_type: event.event_type.clone(),
            title: "Example".into(),
            message: "Example event".into(),
            occurred_at_unix: event.occurred_at_unix,
        })
    }

    async fn receive_alerts(
        listener: tokio::net::TcpListener,
        captured_srv: Arc<StdMutex<Vec<String>>>,
    ) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let captured = captured_srv.clone();
            tokio::spawn(async move {
                let read_request = async {
                    let mut data = Vec::new();
                    let mut chunk = [0_u8; 1024];
                    loop {
                        let n = stream.read(&mut chunk).await?;
                        if n == 0 || data.len() + n > 8192 {
                            return Err(std::io::ErrorKind::InvalidData.into());
                        }
                        data.extend_from_slice(&chunk[..n]);
                        if let Some(end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&data[..end]);
                            let length = headers
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if data.len() >= end.saturating_add(4).saturating_add(length) {
                                return Ok::<_, std::io::Error>(
                                    String::from_utf8_lossy(&data).into_owned(),
                                );
                            }
                        }
                    }
                };
                if let Ok(Ok(body)) =
                    tokio::time::timeout(Duration::from_secs(2), read_request).await
                {
                    captured.lock().expect("captured lock").push(body);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
                    .await;
            });
        }
    }

    async fn publish_webhook_events(state: &relvo_panel_core::state::AppState, event: &str) {
        let quota = event == "node_quota_alert";
        let notification = PanelEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: event.to_owned(),
            actor_id: None,
            payload: if quota {
                serde_json::json!({
                    "node_id": uuid::Uuid::new_v4(),
                    "action": "alert",
                    "counted_quota_bytes": "101",
                    "monthly_traffic_limit_bytes": 100,
                    "period_end_unix": 1_701_388_800
                })
            } else if event == "scheduled_backup_failed" {
                serde_json::json!({"stage":"delivery","sink":"s3"})
            } else {
                serde_json::json!({
                    "route_id": uuid::Uuid::new_v4(),
                    "traffic_alert_pct": 80,
                    "traffic_used_bytes": 42,
                    "traffic_limit_bytes": 50
                })
            },
            occurred_at_unix: 1_700_000_000,
        };
        state
            .event_bus
            .publish(notification.clone())
            .await
            .expect("publish");
        if quota {
            // A fresh event ID and timestamp are assigned on every sweep. Wait
            // for a following delivery so the second event is definitely handled.
            let mut repeat = notification;
            repeat.event_id = uuid::Uuid::new_v4();
            repeat.occurred_at_unix += 60;
            state
                .event_bus
                .publish(repeat.clone())
                .await
                .expect("repeat");
            repeat.event_id = uuid::Uuid::new_v4();
            repeat.event_type = "example.event".into();
            state.event_bus.publish(repeat).await.expect("sentinel");
        }
    }

    async fn check_webhook_delivery(enable_telegram: bool, event: &str) {
        use relvo_panel_core::security::entities::security_setting;
        use relvo_panel_core::security::notify::outbox;
        use sea_orm::{ActiveModelTrait as _, EntityTrait as _, Set};
        #[expect(deprecated, reason = "Relvo selects the ring provider for musl builds")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("relvo-serve-alert-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let secret_dir = dir.join("secret");
        std::fs::create_dir_all(&secret_dir).expect("secret dir");
        // Fake webhook server on loopback.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake webhook");
        let addr = listener.local_addr().expect("addr");
        let captured: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let server = tokio::spawn(receive_alerts(listener, captured.clone()));
        let db_url = format!("sqlite://{}?mode=rwc", dir.join("panel.db").display());
        let assembled = assemble(&db_url, "", "", &[], &secret_dir)
            .await
            .expect("assemble");
        let state = assembled.state.clone();
        // Enable webhook routing in DB settings (secrets come from
        // the runtime args, here: none needed for webhook).
        let svc = SecuritySettingsService::new(state.db.clone());
        svc.get().await.expect("settings row");
        let row = security_setting::Entity::find_by_id(1)
            .one(&state.db)
            .await
            .expect("settings query")
            .expect("settings row exists");
        let mut active: security_setting::ActiveModel = row.into();
        active.alert_tg_enabled = Set(enable_telegram);
        active.alert_tg_chat_id = Set(Some("42".to_owned()));
        active.alert_webhook_enabled = Set(true);
        active.alert_webhook_url = Set(Some(format!("http://{addr}/hook")));
        active.update(&state.db).await.expect("enable webhook");
        let handle = spawn_alert_subscriber_with(
            state.clone(),
            None,
            None,
            |mut config: AlertConfig| {
                config.allow_loopback_http = true;
                Notifier::new(config)
            },
            example_alert,
        );
        publish_webhook_events(&state, event).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let hit = captured.lock().expect("captured lock").clone();
            let last = if event == "node_quota_alert" {
                "example.event"
            } else {
                event
            };
            let quota_checked = if event == "node_quota_alert" {
                let rows = outbox::Entity::find().all(&state.db).await.unwrap();
                rows.len() == 2 && rows.iter().all(|row| row.delivered & outbox::WEBHOOK != 0)
            } else {
                true
            };
            if quota_checked
                && hit.iter().any(|b| b.contains(last))
                && hit.iter().any(|b| b.contains(event))
            {
                assert_eq!(hit.iter().filter(|b| b.contains(event)).count(), 1);
                assert!(hit.iter().all(|b| !b.contains("period_end_unix")));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "webhook never received {event}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        handle.abort();
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the durable queue lifecycle and worker restart in one end-to-end scenario"
    )]
    async fn core_alert_outbox_survives_broadcast_overflow_and_worker_restart() {
        use relvo_panel_core::security::entities::security_setting;
        use relvo_panel_core::security::notify::outbox;
        use sea_orm::{
            ActiveModelTrait as _, ColumnTrait as _, EntityTrait as _, PaginatorTrait as _,
            QueryFilter as _, Set, TransactionTrait as _,
        };
        #[expect(deprecated, reason = "Relvo selects the ring provider for musl builds")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("relvo-serve-outbox-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("secret")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let server = tokio::spawn(receive_alerts(listener, captured.clone()));
        let url = format!("sqlite://{}?mode=rwc", dir.join("panel.db").display());
        let assembled = assemble(&url, "", "", &[], &dir.join("secret"))
            .await
            .unwrap();
        let state = assembled.state;
        SecuritySettingsService::new(state.db.clone())
            .get()
            .await
            .unwrap();
        let mut setting: security_setting::ActiveModel = security_setting::Entity::find_by_id(1)
            .one(&state.db)
            .await
            .unwrap()
            .unwrap()
            .into();
        setting.alert_webhook_enabled = Set(true);
        setting.alert_webhook_url = Set(Some(format!("http://{addr}/hook")));
        setting.update(&state.db).await.unwrap();

        let mut events = Vec::new();
        let tx = state.db.begin().await.unwrap();
        for _ in 0..384 {
            let node = uuid::Uuid::new_v4();
            let event = PanelEvent {
                event_id: uuid::Uuid::new_v4(),
                event_type: "node_expired".into(),
                actor_id: None,
                payload: serde_json::json!({"node_id": node, "deadline_unix": 10}),
                occurred_at_unix: 11,
            };
            state.event_bus.stage(&tx, &event).await.unwrap();
            events.push((node, event));
        }
        tx.commit().await.unwrap();
        for (_, event) in &events {
            state.event_bus.publish(event.clone()).await.unwrap();
        }
        let not_yet_published = PanelEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: "node_expired".into(),
            actor_id: None,
            payload: serde_json::json!({"node_id": uuid::Uuid::new_v4(), "deadline_unix": 12}),
            occurred_at_unix: 13,
        };
        let tx = state.db.begin().await.unwrap();
        state
            .event_bus
            .stage(&tx, &not_yet_published)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(outbox::Entity::find().count(&state.db).await.unwrap(), 384);
        let spawn = || {
            spawn_alert_subscriber_with(
                state.clone(),
                None,
                None,
                |mut config| {
                    config.allow_loopback_http = true;
                    Notifier::new(config)
                },
                |_| None,
            )
        };
        let worker = spawn();
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if outbox::Entity::find()
                    .filter(outbox::Column::CompletedAt.is_not_null())
                    .count(&state.db)
                    .await
                    .unwrap()
                    >= 8
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        worker.abort();
        let _ = worker.await;
        let completed = outbox::Entity::find()
            .filter(outbox::Column::CompletedAt.is_not_null())
            .count(&state.db)
            .await
            .unwrap();
        assert!(completed < 384);
        let worker = spawn();
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if outbox::Entity::find()
                    .filter(outbox::Column::CompletedAt.is_not_null())
                    .count(&state.db)
                    .await
                    .unwrap()
                    == 384
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let hits = captured.lock().unwrap();
        for (node, event) in events {
            let received: Vec<_> = hits
                .iter()
                .filter(|body| body.contains(&node.to_string()))
                .collect();
            assert!(!received.is_empty(), "lost alert {node}");
            assert!(
                received.iter().all(|body| {
                    body.lines().any(|line| {
                        line.eq_ignore_ascii_case(&format!("idempotency-key: {}", event.event_id))
                    })
                }),
                "missing stable idempotency key"
            );
        }
        assert!(hits.len() <= 385, "more than one ambiguous in-flight retry");
        drop(hits);
        worker.abort();
        server.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
