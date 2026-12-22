//! Database-backed adapters for the hub.
//!
//! `Hub::from_state` connects the hub to the services in `AppState`.
//! The binary supplies a [`PanelSigner`](super::signer::PanelSigner)
//! because `CaService` exposes no general-purpose signing method.

use std::sync::Arc;

use async_trait::async_trait;
use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::{
    CertRenewRequest, CertRenewResponse, CrlUpdate, TrafficBatchAck, TrafficBatchReport,
};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use uuid::Uuid;

use super::seams::{CertRenewer, CrlSource, HintSource, NodeKeySource, TrafficSink};
use super::snapshot_db::DbSnapshotSource;
use crate::entity::{node, route, workspace_member};
use crate::error::{ApiError, ErrorCode};
use crate::services::billing::BillingService;
use crate::services::ca::CaService;
use crate::services::quota::map_db;
use crate::state::AppState;

fn internal(message: &str) -> ApiError {
    ApiError::internal(message)
}

/// `NODE.ed25519_pubkey` -> verifying key.
pub struct DbNodeKeySource {
    db: DatabaseConnection,
}

impl DbNodeKeySource {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl NodeKeySource for DbNodeKeySource {
    async fn node_key(&self, node_id: Uuid) -> Result<Option<VerifyingKey>, ApiError> {
        let Some(row) = node::Entity::find_by_id(node_id)
            .one(&self.db)
            .await
            .map_err(map_db)?
        else {
            return Ok(None);
        };
        let key = relvo_crypto::ed25519::public_key_from_hex(&row.ed25519_pubkey)
            .map_err(|_| internal("stored node public key is malformed"))?;
        Ok(Some(key))
    }
}

mod delivery;
pub use delivery::DeliveryHealth;

mod status;
pub use status::DbRouteStatusSink;

/// Billing ingest through `BillingService`. Uses
/// `ingest_and_flush` so the ack is produced only after the flush
/// transaction commits (agent WAL contract) and concurrent reports
/// coalesce into the same transaction.
pub struct DbTrafficSink {
    service: Arc<BillingService>,
}

impl DbTrafficSink {
    #[must_use]
    pub fn with_service(service: Arc<BillingService>) -> Self {
        Self { service }
    }

    /// Build a new queue bound to this panel's database and event bus.
    /// Use [`Self::with_service`] to share an existing worker and its policies.
    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        Self::with_service(Arc::new(BillingService::with_parts(
            state.db.clone(),
            crate::services::billing::QueueConfig::default(),
            Some(state.rule_billing_cache.clone()),
            Some(state.event_bus.clone()),
        )))
    }
}

#[async_trait]
impl TrafficSink for DbTrafficSink {
    async fn ingest(
        &self,
        authed_node: Uuid,
        report: &TrafficBatchReport,
    ) -> Result<TrafficBatchAck, ApiError> {
        let batch = crate::services::billing::IngestBatch::from_proto(report)?;
        let ack = self.service.ingest_and_flush(authed_node, batch).await?;
        Ok(self.receipt(&ack))
    }

    async fn ingest_page(
        &self,
        authed_node: Uuid,
        page: &relvo_proto::v1::TrafficBatchPage,
    ) -> Result<TrafficBatchAck, ApiError> {
        let ack = self.service.ingest_page(authed_node, page).await?;
        Ok(self.receipt(&ack))
    }
}

impl DbTrafficSink {
    fn receipt(&self, ack: &crate::services::billing::TrafficBatchAck) -> TrafficBatchAck {
        TrafficBatchAck {
            seq_id: u64::try_from(ack.seq_id).unwrap_or(u64::MAX),
            accepted_items: ack.accepted_items,
            accelerated_rule_ids: ack
                .accelerated_rule_ids
                .iter()
                .map(Uuid::to_string)
                .collect(),
            quota_near_limit: ack.quota_near_limit,
            remaining_bytes: ack.remaining_bytes,
            cumulative_accounting: self.service.cumulative_accounting(),
        }
    }
}

/// CRL reads over `CaService::current_crl_update` (epoch-bound).
/// Without a wired CA service this fails closed (`Err`) rather
/// than emitting an unsigned update agents must reject anyway.
pub struct DbCrlSource {
    ca: Option<Arc<CaService>>,
}

impl DbCrlSource {
    #[must_use]
    pub fn new(ca: Option<Arc<CaService>>) -> Self {
        Self { ca }
    }

    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        Self::new(state.ca_service.clone())
    }
}

impl CrlSource for DbCrlSource {
    fn version_hint(&self) -> Option<u64> {
        self.ca.as_ref().map(|ca| ca.crl_version())
    }

    fn current(&self) -> Result<(u64, CrlUpdate), ApiError> {
        let Some(ca) = &self.ca else {
            return Err(internal("CA service not wired; CRL unavailable"));
        };
        let update = ca.current_crl_update()?;
        Ok((update.crl_version, update))
    }
}

/// Issue only for an authenticated node, using its enrolled key and the
/// same atomic ledger checks as the CA's local renewal API. Never trust
/// a key from the request body.
pub struct DbCertRenewer {
    ca: Option<Arc<CaService>>,
    db: DatabaseConnection,
}

impl DbCertRenewer {
    #[must_use]
    pub fn new(ca: Option<Arc<CaService>>, db: DatabaseConnection) -> Self {
        Self { ca, db }
    }

    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        Self::new(state.ca_service.clone(), state.db.clone())
    }
}

#[async_trait]
impl CertRenewer for DbCertRenewer {
    async fn rotate(
        &self,
        node: Uuid,
        request_id: &str,
        report: &relvo_proto::v1::CaRotation,
    ) -> Result<Option<relvo_proto::v1::CaRotation>, ApiError> {
        let ca = self.ca.as_ref().ok_or_else(|| internal("CA unavailable"))?;
        ca.handle_rotation(node, request_id, report).await
    }

    async fn renew(
        &self,
        authed_node: Uuid,
        request: &CertRenewRequest,
    ) -> Result<CertRenewResponse, ApiError> {
        let Some(ca) = &self.ca else {
            return Err(internal("CA service not wired; cert renew unavailable"));
        };
        let serial = request.current_serial_hex.trim().to_lowercase();
        if serial.is_empty() {
            return Err(ApiError::bad_request("current_serial_hex required"));
        }
        if request.node_id != authed_node.to_string() {
            return Err(ApiError::unauthorized(
                "certificate serial not issued to this node",
            ));
        }
        let node_row = node::Entity::find_by_id(authed_node)
            .one(&self.db)
            .await
            .map_err(map_db)?
            .ok_or_else(|| internal("authenticated node not enrolled"))?;
        let issued_cert = ca
            .renew_issued(authed_node, &serial, &[], &[], &node_row.ed25519_pubkey)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::Conflict, "certificate renewal not due"))?;
        let crl = ca.current_crl_update()?;
        Ok(CertRenewResponse {
            cert_pem: issued_cert.cert_pem,
            ca_bundle_pem: issued_cert.ca_bundle_pem,
            crl_signed_payload: crl.panel_signature,
            expires_at_unix: issued_cert.expires_at_unix,
        })
    }
}

/// Route -> workspace -> first member (sorted by user id string).
pub struct DbHintSource {
    db: DatabaseConnection,
}

impl DbHintSource {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl HintSource for DbHintSource {
    async fn user_for_route(&self, route_id: Uuid) -> Result<Option<String>, ApiError> {
        let Some(route_row) = route::Entity::find_by_id(route_id)
            .one(&self.db)
            .await
            .map_err(map_db)?
        else {
            return Ok(None);
        };
        let members = workspace_member::Entity::find()
            .filter(workspace_member::Column::WorkspaceId.eq(route_row.workspace_id))
            .all(&self.db)
            .await
            .map_err(map_db)?;
        Ok(members.into_iter().map(|m| m.user_id.to_string()).min())
    }
}

/// Build a hub wired to `AppState` DB/services. The binary must
/// supply the panel signer (see module docs).
impl super::Hub {
    /// DB-backed hub from app state + injected signer.
    ///
    /// Production construction is fallible: when a `CaService` is
    /// wired, the injected signer's verifying key MUST equal the
    /// CA panel key — otherwise `AuthResult` would advertise a
    /// key under which CA-signed CRL/CA-bundle material does not
    /// verify at agents, silently disabling revocation. The binary
    /// must supply a signer backed by the same panel key as `CaService`.
    pub fn from_state(
        state: &AppState,
        signer: Arc<dyn super::PanelSigner>,
        limits: super::HubLimits,
    ) -> Result<Arc<Self>, ApiError> {
        Self::from_state_with_traffic(state, signer, limits, DbTrafficSink::from_state(state))
    }

    /// Share a panel's billing queue with its workers and shutdown handler.
    pub fn from_state_with_traffic(
        state: &AppState,
        signer: Arc<dyn super::PanelSigner>,
        limits: super::HubLimits,
        traffic: DbTrafficSink,
    ) -> Result<Arc<Self>, ApiError> {
        if let Some(ca) = &state.ca_service
            && signer.verifying_key().to_bytes() != ca.panel_verifying_key().to_bytes()
        {
            return Err(internal(
                "panel signer does not match CA panel key; refusing to construct hub",
            ));
        }
        let epoch = if state.cluster_epoch.is_empty() {
            state
                .ca_service
                .as_ref()
                .map_or_else(String::new, |ca| ca.cluster_epoch().to_owned())
        } else {
            state.cluster_epoch.clone()
        };
        Ok(Self::new(super::HubDeps {
            cluster_epoch: epoch.clone(),
            event_bus: state.event_bus.clone(),
            keys: Arc::new(DbNodeKeySource::new(state.db.clone())),
            snapshots: Arc::new(DbSnapshotSource::new(state.db.clone(), epoch)),
            statuses: Arc::new(
                DbRouteStatusSink::new(state.db.clone()).with_bus(state.event_bus.clone()),
            ),
            traffic: Arc::new(traffic),
            crl: Arc::new(DbCrlSource::from_state(state)),
            certs: Arc::new(DbCertRenewer::from_state(state)),
            hints: Arc::new(DbHintSource::new(state.db.clone())),
            signer,
            nonce_cache: Arc::new(relvo_crypto::ed25519::NonceCache::new(4096)),
            limits,
            hub_registry: Some(state.hub_registry.clone()),
        }))
    }
}
