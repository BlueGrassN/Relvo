//! Panel application state injected into every handler.
//!
//! Seams: the three frozen panel-core traits (`PolicyAuthorizer`,
//! `ExternalAuthenticator`, `EventBus`) plus the panel-relevant
//! `RateCalculator` from `relvo-core`. Transport/data-plane traits stay
//! in agent/core crates. The `rate_calculator` field is optional.
//! Billing consumers must treat `None` as a configuration error
//! and never fall back to a zero rate.
//!
//! The hub shares a `node_id -> ControlEnvelope sender` registry
//! with the application. State also holds the opaque `cluster_epoch`
//! and monotonic configuration and CRL versions. Keep key material
//! out of logs by omitting `Debug` on application state.

mod streams;
pub use streams::AssignedStreams;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use sea_orm::sqlx::sqlite::SqliteJournalMode;
use sea_orm::{ConnectOptions, Database, DatabaseConnection, DbErr};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::dto::enums::ResetCycle;
use crate::traits::{EventBus, ExternalAuthenticator, PolicyAuthorizer};

/// SQLite busy timeout applied by [`connect_sqlite`] (15000 ms would mask
/// lock contention; the pinned contract is 5000 ms).
pub const SQLITE_BUSY_TIMEOUT_MS: u64 = 5000;

/// Channel sender towards one connected agent node.
pub type HubSender = mpsc::Sender<relvo_proto::v1::ControlEnvelope>;

/// Minimum per-route metadata the billing micro-batch path needs without
/// a database read. Refreshed by route CRUD, read by billing ingest.
/// Contains no secret material.
#[derive(Debug, Clone)]
pub struct RuleBillingMeta {
    pub route_id: Uuid,
    pub workspace_id: Uuid,
    pub user_id: Option<Uuid>,
    pub applied_multiplier_bps: i32,
    pub applied_overhead_bps: i32,
    pub traffic_limit_bytes: Option<i64>,
    pub traffic_reset_cycle: ResetCycle,
    pub traffic_reset_at: Option<DateTime<Utc>>,
}

/// Connect to SQLite with the pinned pragmas: WAL journal mode and
/// `busy_timeout = 5000ms` on *every* pooled connection (via sqlx
/// connect options, not a one-off `PRAGMA`), creating the file if absent.
pub async fn connect_sqlite(url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut options = ConnectOptions::new(url);
    options.map_sqlx_sqlite_opts(|opts| {
        opts.journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
            .create_if_missing(true)
    });
    Database::connect(options).await
}

/// Shared panel state. Clone is cheap (all shared handles are `Arc`).
#[derive(Clone)]
pub struct AppState {
    pub db: DatabaseConnection,
    pub authorizer: Arc<dyn PolicyAuthorizer>,
    pub external_auth: Arc<dyn ExternalAuthenticator>,
    pub event_bus: Arc<dyn EventBus>,
    /// Optional billing rate engine. Billing requires a configured engine.
    pub rate_calculator: Option<Arc<dyn relvo_core::traits::RateCalculator>>,
    /// Optional additional lifetime managed by the embedding.
    pub route_activation_gate: Option<Arc<dyn crate::services::route::RouteActivationGate>>,
    /// The same optional guard provider used by signing and settlement.
    pub flow_coordinator: Option<Arc<dyn crate::hub::flow::FlowCoordinator>>,
    /// Certificate-only stream transports registered by the embedding.
    pub assigned_streams: AssignedStreams,
    /// Optional selector installed by the embedding. Route admission uses
    /// this capability, while per-connection decisions remain agent-local.
    pub target_selector: Option<Arc<dyn relvo_core::TargetSelector>>,
    /// Active-rule billing metadata cache (route CRUD writes, billing reads).
    ///
    /// The map itself has no size limit. Billing ingest and route CRUD
    /// must keep at most one entry per live route and evict entries on
    /// deletion so that the route quota bounds the cache.
    pub rule_billing_cache: Arc<DashMap<Uuid, RuleBillingMeta>>,
    /// Connected-agent registry for the hub (`node_id` -> sender).
    ///
    /// The hub maintains exactly one sender per node
    /// (overwrite on reconnect) and removal on disconnect, so the map
    /// stays sized by the connected-node count, not connection churn.
    pub hub_registry: Arc<DashMap<Uuid, HubSender>>,
    pub status_filter: Option<Arc<dyn crate::routes::status_page::PublicFilter>>,
    pub diag_links: crate::routes::diag::links::LinkWindow,
    /// User dispatchers share the same caps across all HTTP routers.
    pub diag_limiter: Arc<crate::routes::diag_reach::DiagInflightLimiter>,
    pub secret_base_path: String,
    pub panel_domain: String,
    /// Published after the authenticated private listener has bound successfully.
    pub agent_endpoints: tokio::sync::watch::Sender<Vec<String>>,
    /// Opaque cluster epoch string (protocol.md §4); empty until the CA
    /// service provisions it.
    pub cluster_epoch: String,
    /// Monotonic config version published by route/node services.
    pub config_version: Arc<AtomicU64>,
    /// Monotonic CRL version published by the CA service.
    pub crl_version: Arc<AtomicU64>,
    /// Cookie-session store handle. The binary supplies the
    /// database-backed store. Auth routes fail closed
    /// (401/internal) when absent — never fall back to anonymous.
    pub session_store: Option<Arc<crate::services::auth::SessionStore>>,
    /// Private CA service handle, initially `None`.
    pub ca_service: Option<Arc<crate::services::ca::CaService>>,
    /// Optional embedding policy, evaluated before issuing a login session.
    pub login_policy: Option<Arc<dyn crate::services::auth::LoginPolicy>>,
    /// Database-backed login limiter handle, initially `None`.
    pub login_limiter: Option<Arc<crate::services::auth::LoginLimiter>>,
    /// Backup service handle. This stays `None` until
    /// the binary wires it from its secret dir. Backup routes
    /// fail closed (500) when absent, never anonymously.
    pub backup_service: Option<Arc<crate::backup::BackupService>>,
    /// Host secret dir holding `ca_master.key` (0600); the backup
    /// config store seals its secret columns under this master
    /// key. `None` until the binary wires it.
    pub secret_dir: Option<std::path::PathBuf>,
}

impl AppState {
    #[must_use]
    pub fn control_endpoints(&self) -> Vec<String> {
        self.agent_endpoints.borrow().clone()
    }

    /// Build state with empty caches/registries and zeroed versions.
    /// Callers override the remaining scalar fields as needed.
    pub fn new(
        db: DatabaseConnection,
        authorizer: Arc<dyn PolicyAuthorizer>,
        external_auth: Arc<dyn ExternalAuthenticator>,
        event_bus: Arc<dyn EventBus>,
        secret_base_path: impl Into<String>,
    ) -> Self {
        Self {
            db,
            authorizer,
            external_auth,
            event_bus,
            rate_calculator: None,
            route_activation_gate: None,
            flow_coordinator: None,
            assigned_streams: AssignedStreams::default(),
            target_selector: None,
            rule_billing_cache: Arc::new(DashMap::new()),
            hub_registry: Arc::new(DashMap::new()),
            status_filter: None,
            diag_links: crate::routes::diag::links::LinkWindow::default(),
            diag_limiter: Arc::new(crate::routes::diag_reach::DiagInflightLimiter::new(
                crate::routes::diag_reach::MAX_INFLIGHT_GLOBAL,
                crate::routes::diag_reach::MAX_INFLIGHT_PER_SUBJECT,
            )),
            secret_base_path: secret_base_path.into(),
            panel_domain: String::new(),
            agent_endpoints: tokio::sync::watch::Sender::new(Vec::new()),
            cluster_epoch: String::new(),
            config_version: Arc::new(AtomicU64::new(0)),
            crl_version: Arc::new(AtomicU64::new(0)),
            session_store: None,
            ca_service: None,
            login_policy: None,
            login_limiter: None,
            backup_service: None,
            secret_dir: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use async_trait::async_trait;
    use sea_orm::{ConnectionTrait, DbBackend, QueryResult, Statement};
    use tokio::sync::broadcast;

    use super::*;
    use crate::traits::{AuthAction, AuthResource, AuthSubject, ExternalCredential, PanelEvent};

    struct AllowAll;

    #[async_trait]
    impl PolicyAuthorizer for AllowAll {
        async fn authorize(
            &self,
            _subject: &AuthSubject,
            _action: AuthAction,
            _resource: AuthResource,
            _owner_id: Option<Uuid>,
        ) -> Result<(), crate::error::ApiError> {
            Ok(())
        }
    }

    struct NoExternalAuth;

    #[async_trait]
    impl ExternalAuthenticator for NoExternalAuth {
        async fn authenticate(
            &self,
            _cred: &ExternalCredential,
        ) -> Result<Option<AuthSubject>, crate::error::ApiError> {
            Ok(None)
        }
    }

    struct LocalBus {
        tx: broadcast::Sender<PanelEvent>,
    }

    #[async_trait]
    impl EventBus for LocalBus {
        async fn publish(&self, event: PanelEvent) -> Result<(), crate::error::ApiError> {
            let _ = self.tx.send(event);
            Ok(())
        }

        fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
            self.tx.subscribe()
        }
    }

    struct UnitRate;

    impl relvo_core::traits::RateCalculator for UnitRate {
        fn calculate_billable_bytes(&self, _usage: &relvo_core::types::BillingUsageInput) -> u64 {
            0
        }
    }

    fn test_state(db: DatabaseConnection) -> AppState {
        let (tx, _rx) = broadcast::channel::<PanelEvent>(16);
        let mut state = AppState::new(
            db,
            Arc::new(AllowAll),
            Arc::new(NoExternalAuth),
            Arc::new(LocalBus { tx }),
            "/panel-secret",
        );
        state.rate_calculator = Some(Arc::new(UnitRate));
        state
    }

    async fn pragma_string(db: &DatabaseConnection, pragma: &str) -> String {
        let stmt = Statement::from_string(DbBackend::Sqlite, format!("PRAGMA {pragma}").as_str());
        let row: QueryResult = db
            .query_one_raw(stmt)
            .await
            .expect("pragma query")
            .expect("row");
        row.try_get_by_index::<String>(0).expect("text column")
    }

    async fn pragma_i64(db: &DatabaseConnection, pragma: &str) -> i64 {
        let stmt = Statement::from_string(DbBackend::Sqlite, format!("PRAGMA {pragma}").as_str());
        let row: QueryResult = db
            .query_one_raw(stmt)
            .await
            .expect("pragma query")
            .expect("row");
        row.try_get_by_index::<i64>(0).expect("int column")
    }

    #[tokio::test]
    async fn connect_sqlite_applies_wal_and_busy_timeout() {
        let dir = std::env::temp_dir().join(format!("relvo-state-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("panel.db");
        let url = format!("sqlite://{}", path.display());

        let db = connect_sqlite(&url).await.expect("connect file sqlite");
        assert_eq!(pragma_string(&db, "journal_mode").await, "wal");
        assert_eq!(
            pragma_i64(&db, "busy_timeout").await,
            i64::try_from(SQLITE_BUSY_TIMEOUT_MS).expect("fits i64")
        );
        db.close().await.expect("close");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn app_state_constructs_on_in_memory_sqlite() {
        let db = connect_sqlite("sqlite::memory:")
            .await
            .expect("connect in-memory sqlite");
        let state = test_state(db);

        let route_id = Uuid::new_v4();
        state.rule_billing_cache.insert(
            route_id,
            RuleBillingMeta {
                route_id,
                workspace_id: Uuid::new_v4(),
                user_id: None,
                applied_multiplier_bps: 10_000,
                applied_overhead_bps: 10_000,
                traffic_limit_bytes: Some(1_000_000),
                traffic_reset_cycle: ResetCycle::Monthly,
                traffic_reset_at: None,
            },
        );

        // Clones share the caches and version counters (Arc semantics).
        let clone_state = state.clone();
        assert!(clone_state.rule_billing_cache.contains_key(&route_id));
        assert_eq!(
            clone_state
                .rate_calculator
                .as_ref()
                .expect("rate calculator wired in tests")
                .calculate_billable_bytes(&relvo_core::types::BillingUsageInput {
                    rule_id: route_id,
                    user_id: Uuid::nil(),
                    leg_role: relvo_proto::v1::LegRole::Ingress,
                    raw_in: 1,
                    raw_out: 2,
                    wire_rx: 0,
                    wire_tx: 0,
                    diag_bytes: 0,
                    timestamp_unix: 0,
                    tx_multiplier_bps: 10_000,
                    rx_multiplier_bps: 10_000,
                    header_calib_bps: 10_000,
                }),
            0
        );

        clone_state.config_version.store(41, Ordering::SeqCst);
        assert_eq!(state.config_version.load(Ordering::SeqCst), 41);
        let _ = state.hub_registry.get(&Uuid::nil());
    }
}
