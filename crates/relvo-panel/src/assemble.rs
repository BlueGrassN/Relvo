//! Panel startup assembles the database and migrations, default community
//! traits, CA, hub, and billing service. It also handles first-run setup.
//!
//! Order matters: a pending backup restore is activated
//! ([`activate_pending_restore_if_any`]) *before* the live pool is
//! opened, so the swap never races a pooled connection; migrations
//! run before CA load (the `ca_store` table must exist); the
//! traffic sink receives the same billing instance whose flusher
//! this binary spawns and drains. The panel signer is derived from
//! `ca_store` under the master key and the hub constructor
//! validates it against the CA panel key before any socket is bound.

#[cfg(unix)]
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use relvo_crypto::Zeroizing;
use relvo_panel_core::migration::{Schema, community_schema};
use sea_orm::{DatabaseConnection, EntityTrait};
use tokio::sync::broadcast;

use relvo_panel_core::backup::ActivationOutcome;
use relvo_panel_core::entity::ca_store;
use relvo_panel_core::error::{ApiError, ErrorCode};
use relvo_panel_core::hub::Hub;
use relvo_panel_core::hub::signer::{Ed25519Signer, PanelSigner};
use relvo_panel_core::services::auth::sha256::hex_decode;
use relvo_panel_core::services::auth::{
    AuthService, BootstrapOutcome, CommunityExternalAuthenticator, LoginLimiter, SessionStore,
    WebSessionAuthorizer,
};
use relvo_panel_core::services::billing::{BillingService, QueueConfig};
use relvo_panel_core::services::ca::CaService;
use relvo_panel_core::services::ca::storage;
use relvo_panel_core::services::rate_calculator::DefaultRateCalculator;
use relvo_panel_core::state::{AppState, connect_sqlite};
use relvo_panel_core::traits::{EventBus, PanelEvent};

/// Staging directory name under the secret dir
/// (`<secret_dir>/backup-staging`): the single source for the
/// stage endpoint's pending-restore marker + staged artifacts and
/// the boot-time activation below.
pub(crate) const BACKUP_STAGING_DIR_NAME: &str = "backup-staging";

/// File path of the live SQLite database named by a database URL
/// (`sqlite://<path>[?query]`, `sqlite:<path>`, or a bare path).
/// `None` for in-memory databases, which have no file to swap.
fn live_db_path_from_url(database_url: &str) -> Option<PathBuf> {
    let raw = database_url.trim();
    if raw.contains("mode=memory") {
        return None;
    }
    // Mirror sqlx's `SqliteConnectOptions` parser exactly: it
    // splits only on `?` (query) and percent-decodes the rest, so
    // a `#` is a literal filename character, never a fragment
    // delimiter (an encoded `%23` decodes to the same `#`).
    let path_part = raw.split('?').next()?;
    let rest = path_part
        .strip_prefix("sqlite://")
        .or_else(|| path_part.strip_prefix("sqlite:"))
        .unwrap_or(path_part);
    if rest.is_empty() || rest == ":memory:" {
        return None;
    }
    // Percent-decode `%XX` the way the SQLite URL driver does, so
    // an encoded configured path still resolves to the live file.
    let bytes = rest.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(pair) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(pair, 16)
        {
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    // Preserve the exact bytes on Unix and use lossy UTF-8 elsewhere.
    #[cfg(unix)]
    let path = std::ffi::OsString::from_vec(decoded);
    #[cfg(not(unix))]
    let path = std::ffi::OsString::from(String::from_utf8_lossy(&decoded).into_owned());
    Some(PathBuf::from(path))
}

/// Activate a pending restore at startup. If the backup staging directory
/// under `secret_dir` contains a pending marker, swap the staged database
/// into the live file named by `database_url`. The stage endpoint uses
/// the same paths, with staging beside the CA master key.
/// No marker is a no-op — including for `:memory:` URLs, which
/// have no file to swap and never have a marker in practice.
///
/// Fail-closed: an unreadable marker, an unparseable live path,
/// or any activation error aborts startup (marker retained for
/// operator repair + retry) instead of silently booting over the
/// old database. Logs carry only the outcome kind / error
/// category — never paths, epochs, or secret material.
pub(crate) async fn activate_pending_restore_if_any(
    database_url: &str,
    secret_dir: &Path,
    schema: &Schema,
) -> anyhow::Result<ActivationOutcome> {
    let staging_dir = secret_dir.join(BACKUP_STAGING_DIR_NAME);
    // `read_pending_restore` reports `None` for anything that is
    // not a regular file. A directory, dangling symlink, or fifo
    // at the marker path (or a non-directory staging path) is a
    // corrupt marker shape and must fail closed below, never
    // boot silently over the old database.
    let marker_path = staging_dir.join(relvo_panel_core::backup::PENDING_MARKER_FILENAME);
    let marker_unreadable_shape = marker_path.symlink_metadata().is_ok()
        || std::fs::metadata(&staging_dir).is_ok_and(|meta| !meta.is_dir());
    match relvo_panel_core::backup::read_pending_restore(&staging_dir) {
        Ok(None) => {
            if marker_unreadable_shape {
                tracing::error!(
                    category = "corrupt_pending_restore_marker",
                    "backup restore activation refused: pending marker unreadable; marker retained"
                );
                anyhow::bail!("pending restore activation failed: corrupt_pending_restore_marker");
            }
            tracing::debug!("backup restore activation: no pending restore");
            return Ok(ActivationOutcome::None);
        }
        Ok(Some(_)) => {}
        Err(err) => {
            let category = err.code.as_str();
            tracing::error!(
                category,
                "backup restore activation refused: pending marker unreadable; marker retained"
            );
            anyhow::bail!("pending restore activation failed: {category}");
        }
    }
    let Some(live_db_path) = live_db_path_from_url(database_url) else {
        tracing::error!(
            category = "live_database_path_unavailable",
            "backup restore activation refused: live database path unavailable; marker retained"
        );
        anyhow::bail!("pending restore activation failed: live_database_path_unavailable");
    };
    let outcome = match relvo_panel_core::backup::activate_pending_restore(
        &staging_dir,
        &live_db_path,
        secret_dir,
        schema,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            let category = err.code.as_str();
            tracing::error!(
                category,
                "backup restore activation failed; refusing to start, marker retained"
            );
            anyhow::bail!("pending restore activation failed: {category}");
        }
    };
    match &outcome {
        ActivationOutcome::Swapped { .. } => {
            tracing::info!(outcome = "swapped", "backup restore activated at boot");
        }
        ActivationOutcome::AlreadySwapped => {
            tracing::info!(
                outcome = "already_swapped",
                "backup restore activation completed at boot"
            );
        }
        ActivationOutcome::None => {
            tracing::debug!(
                outcome = "none",
                "backup restore activation: no pending restore"
            );
        }
    }
    Ok(outcome)
}

/// In-process broadcast bus (binary-owned default `EventBus`;
/// panel-core exposes the trait only). Slow subscribers lag and
/// drop (broadcast semantics); the SSE mounter maps drops to a
/// resync event for the browser.
#[derive(Debug)]
pub struct LocalBus {
    sender: broadcast::Sender<PanelEvent>,
}

impl LocalBus {
    /// Bus with the given channel capacity (events buffered per
    /// subscriber before lag-drop).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let (sender, _rx) = broadcast::channel(capacity.max(1));
        Self { sender }
    }
}

#[async_trait]
impl EventBus for LocalBus {
    async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
        // No subscribers is success, not an error: events are
        // fire-and-forget notifications with no durable sink.
        let _ = self.sender.send(event);
        Ok(())
    }

    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        self.sender.subscribe()
    }
}

/// Events buffered per SSE subscriber before lag-drop.
pub const BUS_CAPACITY: usize = 256;

/// Everything `serve` needs after assembly.
pub struct Assembled {
    /// Fully wired application state.
    pub state: AppState,
    /// Agent hub (already signer-validated).
    pub hub: Arc<Hub>,
    /// Billing engine (also installed as the panel-core global).
    pub billing: Arc<BillingService>,
}

/// Activate any pending staged restore *before* opening the
/// live pool (see [`activate_pending_restore_if_any`]), then
/// connect (WAL + busy-timeout via `connect_sqlite`), check the schema,
/// and build state/hub/billing. Fails fast on any inconsistency —
/// callers must not bind a listener on `Err`.
pub async fn assemble(
    database_url: &str,
    secret_base_path: &str,
    panel_domain: &str,
    agent_endpoints: &[String],
    secret_dir: &Path,
) -> anyhow::Result<Assembled> {
    assemble_with_schema(
        database_url,
        secret_base_path,
        panel_domain,
        agent_endpoints,
        secret_dir,
        community_schema(),
    )
    .await
}

/// Check the entire edition schema before loading keys or starting any services.
pub async fn assemble_with_schema(
    database_url: &str,
    secret_base_path: &str,
    panel_domain: &str,
    agent_endpoints: &[String],
    secret_dir: &Path,
    schema: Schema,
) -> anyhow::Result<Assembled> {
    assemble_with_bus(
        database_url,
        secret_base_path,
        panel_domain,
        agent_endpoints,
        secret_dir,
        schema,
        Arc::new(LocalBus::with_capacity(BUS_CAPACITY)),
    )
    .await
}

/// Use the same event bus for the state, billing and hub from the first write.
pub async fn assemble_with_bus(
    database_url: &str,
    secret_base_path: &str,
    panel_domain: &str,
    agent_endpoints: &[String],
    secret_dir: &Path,
    schema: Schema,
    event_bus: Arc<dyn EventBus>,
) -> anyhow::Result<Assembled> {
    // Boot-time restore activation, before any pool connection:
    // the staged DB is swapped into the live file (or startup
    // fails closed with the marker retained) while no other
    // handle to the live database exists.
    activate_pending_restore_if_any(database_url, secret_dir, &schema).await?;
    let db = connect_sqlite(database_url)
        .await
        .map_err(|err| anyhow::anyhow!("database connect failed: {err}"))?;
    schema
        .open(&db)
        .await
        .map_err(|err| anyhow::anyhow!("database schema check failed: {err}"))?;
    if let Err(error) = relvo_panel_core::services::route::model::check_stored_guards(&db).await {
        tracing::warn!(%error, "route preflight failed, snapshots will withhold malformed rules");
    }

    let event_bus: Arc<dyn EventBus> = Arc::new(
        relvo_panel_core::security::notify::outbox::JournalBus::new(db.clone(), event_bus),
    );
    let mut state = AppState::new(
        db.clone(),
        Arc::new(WebSessionAuthorizer),
        Arc::new(CommunityExternalAuthenticator),
        event_bus.clone(),
        secret_base_path.to_owned(),
    );
    // The same schema used for opening and activating this database also
    // governs backup export, validation and staging for both editions.
    state.secret_dir = Some(secret_dir.to_path_buf());
    state.backup_service = Some(Arc::new(relvo_panel_core::backup::BackupService::new(
        db.clone(),
        secret_dir.to_path_buf(),
        secret_dir.join(BACKUP_STAGING_DIR_NAME),
        schema,
    )));
    state.panel_domain = panel_domain.to_owned();
    state.agent_endpoints.send_replace(agent_endpoints.to_vec());
    state.rate_calculator = Some(Arc::new(DefaultRateCalculator));
    state.session_store = Some(SessionStore::new(db.clone()));
    state.login_limiter = Some(LoginLimiter::new(db.clone()));

    let billing = Arc::new(BillingService::with_parts(
        db.clone(),
        QueueConfig::default(),
        Some(state.rule_billing_cache.clone()),
        Some(event_bus.clone()),
    ));

    let ca = CaService::load_or_create(db.clone(), secret_dir, "")
        .await
        .map_err(|err| anyhow::anyhow!("CA load failed: {err}"))?;
    state.cluster_epoch = ca.cluster_epoch().to_owned();
    state
        .crl_version
        .store(ca.crl_version(), std::sync::atomic::Ordering::SeqCst);
    state.ca_service = Some(ca.clone());

    let signer = panel_signer(&db, secret_dir, &ca)
        .await
        .map_err(|err| anyhow::anyhow!("panel signer derivation failed: {err}"))?;
    let signer_dyn: Arc<dyn PanelSigner> = signer;
    // Production pending TTL: 25s gives the maximum agent diag
    // budgets (15s reachability / throughput) their full window
    // plus reply grace, which the 15s `HubLimits::default` cannot
    // (a 15s job's reply would arrive after its registry entry
    // expired). Set explicitly here only — the default stays 15s
    // for tests/other callers; the diag routes additionally reject
    // budgets that exceed `pending_ttl - 2s` at request time.
    let hub_limits = relvo_panel_core::hub::HubLimits {
        pending_ttl: std::time::Duration::from_secs(25),
        ..relvo_panel_core::hub::HubLimits::default()
    };
    let traffic = relvo_panel_core::hub::db::DbTrafficSink::with_service(billing.clone());
    let hub = Hub::from_state_with_traffic(&state, signer_dyn, hub_limits, traffic)
        .map_err(|err| anyhow::anyhow!("hub construction failed (fail fast): {err}"))?;

    relvo_panel_core::hub::db::DbRouteStatusSink::reset_on_startup(&db)
        .await
        .map_err(|err| anyhow::anyhow!("listener status reset failed: {err}"))?;

    Ok(Assembled {
        state,
        hub,
        billing,
    })
}

/// Derive the hub `PanelSigner` from the CA panel key.
///
/// `CaService` exposes the verifying key but has no general signing
/// method. The panel reads the stored key from `ca_store`, decrypts it
/// using `<secret_dir>/ca_master.key` and AAD `relvo-ca-store-v1|<epoch>`,
/// and extracts the Ed25519 seed from its PKCS#8 DER. Both this function
/// and `Hub::from_state` verify the result against
/// `CaService::panel_verifying_key`. A mismatch aborts startup.
async fn panel_signer(
    db: &DatabaseConnection,
    secret_dir: &Path,
    ca: &CaService,
) -> Result<Arc<Ed25519Signer>, ApiError> {
    let master_key = storage::load_or_create_master_key(secret_dir)?;
    let row = ca_store::Entity::find_by_id(1)
        .one(db)
        .await?
        .ok_or_else(|| ApiError::internal("CA panel key material missing"))?;
    let wrapped_hex = row.panel_key_wrapped_hex.as_deref().unwrap_or_default();
    let wrapped =
        hex_decode(wrapped_hex).ok_or_else(|| ApiError::internal("CA panel key corrupt"))?;
    let aad = format!("relvo-ca-store-v1|{}", ca.cluster_epoch());
    let der = relvo_crypto::aead::decrypt_ca_key(&master_key, aad.as_bytes(), &wrapped)
        .map_err(|_| ApiError::internal("CA panel key unwrap failed"))?;
    let seed = storage::seed_from_pkcs8_der(&der)?;
    let seed_hex = Zeroizing::new(relvo_panel_core::services::auth::sha256::hex_encode(&seed));
    let signing_key = relvo_crypto::ed25519::private_key_from_hex(&seed_hex)
        .map_err(|_| ApiError::internal("CA panel key invalid"))?;
    let signer = Arc::new(Ed25519Signer::new(signing_key));
    if signer.verifying_key().to_bytes() != ca.panel_verifying_key().to_bytes() {
        return Err(ApiError::new(
            ErrorCode::InternalError,
            "panel signer does not match CA panel key; refusing to start",
        ));
    }
    Ok(signer)
}

/// First-run bootstrap: when the user table is empty, create the
/// sole super-admin. The generated password (when no init-token
/// file was supplied) is printed **once to stderr** by this
/// function — never through tracing — with a store-it-now warning.
/// Already-bootstrapped databases are a no-op.
pub async fn bootstrap_admin(
    state: &AppState,
    admin_email: &str,
    init_token: Option<&Zeroizing<String>>,
) -> anyhow::Result<()> {
    let auth = AuthService::from_state(state)
        .map_err(|err| anyhow::anyhow!("auth service unavailable: {err}"))?;
    match auth.bootstrap_admin_if_empty(admin_email, init_token).await {
        Ok(BootstrapOutcome::CreatedWithRandomPassword(password)) => {
            eprintln!("==================================================================");
            eprintln!("  FIRST-RUN ADMIN CREATED: {admin_email}");
            eprintln!(
                "  Generated password (shown ONCE, store it now): {}",
                *password
            );
            eprintln!("  Change it immediately after first login.");
            eprintln!("==================================================================");
        }
        Ok(BootstrapOutcome::CreatedFromInitToken) => {
            eprintln!("First-run admin created for {admin_email} from the init token.");
        }
        Err(err) if err.code == ErrorCode::Conflict => {
            tracing::info!("admin bootstrap skipped: users already exist");
        }
        Err(err) => {
            return Err(anyhow::anyhow!("admin bootstrap failed: {err}"));
        }
    }
    Ok(())
}

/// Read an init-token file (bounded, trimmed). The token itself
/// must be at least 32 characters (enforced again by the service).
pub fn read_init_token(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    use std::io::Read as _;

    let mut file = std::fs::File::open(path)
        .map_err(|err| anyhow::anyhow!("cannot open init token file {}: {err}", path.display()))?;
    let mut text = String::new();
    file.by_ref()
        .take(4097)
        .read_to_string(&mut text)
        .map_err(|err| anyhow::anyhow!("cannot read init token file: {err}"))?;
    let trimmed = text.trim().to_owned();
    if trimmed.len() < 32 {
        anyhow::bail!("init token must be at least 32 characters");
    }
    Ok(Zeroizing::new(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_bus_publish_without_subscribers_succeeds() {
        let bus = LocalBus::with_capacity(4);
        let mut rx = bus.subscribe();
        let event = PanelEvent {
            event_id: uuid::Uuid::new_v4(),
            event_type: "route.changed".to_owned(),
            actor_id: None,
            payload: serde_json::json!({}),
            occurred_at_unix: 1,
        };
        assert!(bus.sender.send(event.clone()).is_ok());
        let got = rx.try_recv().expect("delivered");
        assert_eq!(got.event_id, event.event_id);
        assert_eq!(got.event_type, "route.changed");
    }

    #[test]
    fn live_db_path_from_url_forms() {
        assert_eq!(
            live_db_path_from_url("sqlite:///var/lib/relvo/panel.db?mode=rwc"),
            Some(PathBuf::from("/var/lib/relvo/panel.db"))
        );
        assert_eq!(
            live_db_path_from_url("sqlite://rel/panel.db?mode=rwc"),
            Some(PathBuf::from("rel/panel.db"))
        );
        assert_eq!(
            live_db_path_from_url("sqlite:panel.db"),
            Some(PathBuf::from("panel.db"))
        );
        assert_eq!(
            live_db_path_from_url("sqlite:///tmp/my%20db/panel.db"),
            Some(PathBuf::from("/tmp/my db/panel.db"))
        );
        // sqlx splits only on `?`: a literal `#` stays in the
        // filename, and `%23` decodes to the same character.
        assert_eq!(
            live_db_path_from_url("sqlite:///tmp/a#b.db?mode=rwc"),
            Some(PathBuf::from("/tmp/a#b.db"))
        );
        assert_eq!(
            live_db_path_from_url("sqlite:///tmp/a%23b.db?mode=rwc"),
            Some(PathBuf::from("/tmp/a#b.db"))
        );
        assert_eq!(live_db_path_from_url("sqlite://:memory:"), None);
        assert_eq!(
            live_db_path_from_url("sqlite://:memory:?cache=shared"),
            None
        );
        assert_eq!(live_db_path_from_url("sqlite://?mode=memory"), None);
        assert_eq!(live_db_path_from_url("sqlite://"), None);
    }
}
