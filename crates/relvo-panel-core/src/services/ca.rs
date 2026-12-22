//! Private CA service: statically-encrypted root + panel keys,
//! 30-day node certificates with a 24h renewal-check seam, and
//! signed-CRL second-level revocation.
//!
//! At-rest format: the `ca_store` singleton row holds the root
//! cert PEM plus AEAD-wrapped (`relvo_crypto::aead`) root/panel
//! private keys, hex-encoded. The sealing master key is read
//! (bounded, 0600) from `<secret_dir>/ca_master.key`. Wrap metadata
//! (AAD) binds `cluster_epoch`, so wrapped keys cannot be
//! transplanted across epoch restores unaudited.

pub mod control;
pub mod crl;
mod handover;
pub mod load;
mod pairing;
pub mod rotation;
pub mod storage;

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use chrono::{Duration, Utc};
use relvo_crypto::ca::RootCa;
use relvo_crypto::ed25519::{SigningKey, VerifyingKey};
use sea_orm::{ActiveModelTrait, DatabaseConnection, Set};
use uuid::Uuid;

use self::rotation::RootPair;
use crate::entity::ca_store;
use crate::error::ApiError;
use crate::services::auth::sha256::{hex_decode, hex_encode};

/// Node-certificate lifetime minted by the crypto layer.
pub const NODE_CERT_LIFETIME_DAYS: i64 = 30;
/// Renewal-check threshold: certificates are re-issued once the
/// remaining validity drops below 29 days, i.e. a check running
/// every 24h silently renews a cert older than ~24h.
pub const RENEWAL_REMAINING_THRESHOLD: Duration = Duration::days(29);
/// Root CA common name for the generated panel root.
pub const ROOT_CA_COMMON_NAME: &str = "Relvo Panel Root CA";

#[derive(Clone, Default)]
struct PersistedState {
    crl_version: u64,
    revoked: BTreeSet<String>,
    issued: HashMap<String, String>,
}

/// A newly issued (or renewed) node certificate.
pub struct IssuedNodeCert {
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub ca_bundle_pem: String,
    pub serial_hex: String,
    pub expires_at_unix: i64,
}

/// Outcome of a revocation: both CRL wire forms, freshly signed.
pub struct RevocationOutcome {
    pub crl_update: relvo_proto::v1::CrlUpdate,
    pub snapshot: relvo_crypto::crl::CrlSnapshot,
}

pub struct CaService {
    db: DatabaseConnection,
    roots: RwLock<RootPair>,
    /// Sealing master key (from `<secret_dir>/ca_master.key`),
    /// retained so [`Self::rotate_to`] can re-seal root keys under
    /// the same store AAD. Never logged.
    master_key: relvo_crypto::Zeroizing<[u8; 32]>,
    panel_key: SigningKey,
    panel_verifying: VerifyingKey,
    cluster_epoch: String,
    state: Mutex<PersistedState>,
    /// Serializes mutate+persist so concurrent commits cannot
    /// persist out of order or roll back over each other.
    commit_lock: tokio::sync::Mutex<()>,
    control_crl: std::sync::OnceLock<Arc<relvo_crypto::crl::CrlVerifier>>,
    changes: tokio::sync::watch::Sender<()>,
}

/// AAD binding wrapped CA keys to the cluster epoch (also used by
/// the binary's panel-signer derivation; keep in lockstep).
pub(crate) fn store_aad(epoch: &str) -> Vec<u8> {
    format!("relvo-ca-store-v1|{epoch}").into_bytes()
}

impl fmt::Debug for CaService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaService")
            .field("cluster_epoch", &self.cluster_epoch)
            .field("db", &"[REDACTED]")
            .field("control_crl", &"[REDACTED]")
            .field("changes", &"[REDACTED]")
            .field("roots", &"[REDACTED]")
            .field("master_key", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .field("commit_lock", &"[REDACTED]")
            .field("panel_key", &"[REDACTED]")
            .field("panel_verifying", &"[REDACTED]")
            .finish()
    }
}

fn crypto_err() -> ApiError {
    ApiError::internal("CA operation failed")
}

impl CaService {
    #[must_use]
    pub fn cluster_epoch(&self) -> &str {
        &self.cluster_epoch
    }

    #[must_use]
    pub fn panel_public_key_hex(&self) -> String {
        relvo_crypto::ed25519::public_key_to_hex(&self.panel_verifying)
    }

    #[must_use]
    pub fn panel_verifying_key(&self) -> VerifyingKey {
        self.panel_verifying
    }

    #[must_use]
    pub fn crl_version(&self) -> u64 {
        self.state.lock().map_or(0, |s| s.crl_version)
    }

    #[must_use]
    pub fn is_revoked(&self, serial_hex: &str) -> bool {
        let norm = serial_hex.trim().to_lowercase();
        self.state.lock().is_ok_and(|s| s.revoked.contains(&norm))
    }

    fn snapshot_state(&self) -> PersistedState {
        self.state
            .lock()
            .map_or_else(|_| PersistedState::default(), |s| s.clone())
    }

    async fn persist_state(&self, state: &PersistedState) -> Result<(), ApiError> {
        let revoked_json = serde_json::to_string(&state.revoked)
            .map_err(|_| ApiError::internal("CRL state serialization failed"))?;
        let issued_json = serde_json::to_string(&state.issued)
            .map_err(|_| ApiError::internal("CA ledger serialization failed"))?;
        ca_store::ActiveModel {
            id: Set(1),
            cluster_epoch: Set(self.cluster_epoch.clone()),
            crl_version: Set(i64::try_from(state.crl_version).unwrap_or(i64::MAX)),
            revoked_serials_json: Set(revoked_json),
            issued_serials_json: Set(issued_json),
            updated_at: Set(Utc::now()),
            ..Default::default()
        }
        .update(&self.db)
        .await
        .map_err(|_| crypto_err())?;
        Ok(())
    }

    /// Serialize mutate+persist under the async commit lock so
    /// concurrent commits (fleet renewal racing a manual revoke)
    /// persist in memory order and failure rollback can never
    /// clobber an intervening commit. The async lock is held across
    /// the single persist `.await` by design (it is the ordering
    /// primitive); the std state mutex is never held across awaits.
    async fn commit<F: FnOnce(&mut PersistedState)>(
        &self,
        mutate: F,
    ) -> Result<PersistedState, ApiError> {
        let _commit_guard = self.commit_lock.lock().await;
        self.commit_locked(mutate).await
    }

    async fn commit_locked<F: FnOnce(&mut PersistedState)>(
        &self,
        mutate: F,
    ) -> Result<PersistedState, ApiError> {
        let (before, after) = {
            let mut guard = self.state.lock().map_err(|_| crypto_err())?;
            let before = guard.clone();
            let mut after = guard.clone();
            mutate(&mut after);
            *guard = after.clone();
            (before, after)
        };
        if let Err(err) = self.persist_state(&after).await {
            if let Ok(mut guard) = self.state.lock() {
                *guard = before;
            }
            return Err(err);
        }
        Ok(after)
    }

    /// Issue a 30-day node certificate for an enrolled Ed25519 key.
    pub async fn issue_node_cert(
        &self,
        node_id: Uuid,
        dns: &[String],
        ips: &[IpAddr],
        pubkey_hex: &str,
    ) -> Result<IssuedNodeCert, ApiError> {
        let _guard = self.commit_lock.lock().await;
        self.issue_locked(node_id, dns, ips, pubkey_hex).await
    }

    /// Callers hold the commit lock through signing and recording the serial.
    /// Rotation cannot publish another trust bundle between those operations.
    async fn issue_locked(
        &self,
        node_id: Uuid,
        dns: &[String],
        ips: &[IpAddr],
        pubkey_hex: &str,
    ) -> Result<IssuedNodeCert, ApiError> {
        let verifying = relvo_crypto::ed25519::public_key_from_hex(pubkey_hex)
            .map_err(|_| ApiError::bad_request("Invalid enrolled public key"))?;
        let now = Utc::now();
        let dns_refs: Vec<&str> = dns.iter().map(String::as_str).collect();
        let (der, cert_pem) = {
            let roots = self.roots.read().map_err(|_| crypto_err())?;
            let cert = roots
                .active
                .issue_node_for_key(*node_id.as_bytes(), &dns_refs, ips, now, &verifying)
                .map_err(|_| crypto_err())?;
            (cert.der().to_vec(), cert.pem())
        };
        let serial_hex =
            relvo_crypto::crl::certificate_serial_hex(&der).map_err(|_| crypto_err())?;
        let expires_at_unix = (now + Duration::days(NODE_CERT_LIFETIME_DAYS)).timestamp();
        let ledger_value = format!("{node_id}|{expires_at_unix}");
        let serial_clone = serial_hex.clone();
        self.commit_locked(move |s| {
            s.issued.insert(serial_clone, ledger_value);
        })
        .await?;
        Ok(IssuedNodeCert {
            cert_pem,
            cert_der: der,
            ca_bundle_pem: self.ca_bundle_pem(),
            serial_hex,
            expires_at_unix,
        })
    }

    /// 24h renewal-check seam: re-issue when the presented cert is
    /// due (remaining validity < [`RENEWAL_REMAINING_THRESHOLD`]),
    /// was issued to this node, and is not revoked. `Ok(None)` when
    /// not due yet.
    pub async fn renew_if_due(
        &self,
        node_id: Uuid,
        current_serial_hex: &str,
        cert_der: &[u8],
        dns: &[String],
        ips: &[IpAddr],
        pubkey_hex: &str,
    ) -> Result<Option<IssuedNodeCert>, ApiError> {
        let serial_norm = current_serial_hex.trim().to_lowercase();
        // The presented DER must really carry the claimed serial.
        let der_serial = relvo_crypto::crl::certificate_serial_hex(cert_der)
            .map_err(|_| ApiError::bad_request("Invalid certificate"))?;
        if der_serial != serial_norm {
            return Err(ApiError::unauthorized("certificate serial mismatch"));
        }
        let key = relvo_crypto::ed25519::public_key_from_hex(pubkey_hex)
            .map_err(|_| ApiError::unauthorized("invalid enrolled key"))?;
        relvo_crypto::ca::verify_control_node(cert_der, *node_id.as_bytes(), &key)
            .map_err(|_| ApiError::unauthorized("certificate key mismatch"))?;
        self.renew_issued(node_id, &serial_norm, dns, ips, pubkey_hex)
            .await
    }

    /// Both the authenticated control session and local verification path
    /// consult the live ledger under the same commit lock as revocation.
    pub(crate) async fn renew_issued(
        &self,
        node_id: Uuid,
        serial: &str,
        dns: &[String],
        ips: &[IpAddr],
        pubkey_hex: &str,
    ) -> Result<Option<IssuedNodeCert>, ApiError> {
        let _guard = self.commit_lock.lock().await;
        let expires = {
            let state = self.state.lock().map_err(|_| crypto_err())?;
            if state.revoked.contains(serial) {
                return Err(ApiError::unauthorized("certificate revoked"));
            }
            let (_, expiry) = state
                .issued
                .get(serial)
                .and_then(|row| row.split_once('|'))
                .filter(|(owner, _)| *owner == node_id.to_string())
                .ok_or_else(|| {
                    ApiError::unauthorized("certificate serial not issued to this node")
                })?;
            expiry.parse::<i64>().map_err(|_| crypto_err())?
        };
        let remaining = expires.saturating_sub(Utc::now().timestamp());
        if remaining <= 0 {
            return Err(ApiError::unauthorized(
                "certificate expired; re-enroll this node",
            ));
        }
        if remaining >= RENEWAL_REMAINING_THRESHOLD.num_seconds() {
            return Ok(None);
        }
        self.issue_locked(node_id, dns, ips, pubkey_hex)
            .await
            .map(Some)
    }

    /// Revoke a serial and publish a freshly signed CRL (persisted
    /// before returning, so revoke-then-crash cannot lose it).
    pub async fn revoke_serial(&self, serial_hex: &str) -> Result<RevocationOutcome, ApiError> {
        let norm = serial_hex.trim().to_lowercase();
        if norm.is_empty() || !norm.len().is_multiple_of(2) || hex_decode(&norm).is_none() {
            return Err(ApiError::bad_request("Invalid certificate serial"));
        }
        let after = self
            .commit(move |s| {
                s.revoked.insert(norm);
                s.crl_version = s.crl_version.saturating_add(1);
            })
            .await?;
        self.changes.send_replace(());
        if self.control_crl.get().is_some() {
            self.refresh_control_crl().await?;
        }
        let outcome = self.sign_current(&after, Utc::now().timestamp())?;
        tracing::warn!(
            crl_version = after.crl_version,
            outcome = "serial_revoked",
            "CRL published"
        );
        Ok(outcome)
    }

    fn sign_current(
        &self,
        state: &PersistedState,
        issued_at: i64,
    ) -> Result<RevocationOutcome, ApiError> {
        let update = crl::sign_crl_update(
            &self.panel_key,
            &self.cluster_epoch,
            state.crl_version,
            issued_at,
            &state.revoked,
        );
        let snapshot = crl::sign_snapshot(
            &self.panel_key,
            state.crl_version,
            issued_at,
            &state.revoked,
        )?;
        Ok(RevocationOutcome {
            crl_update: update,
            snapshot,
        })
    }

    /// Current wire CRL, freshly signed at call time.
    pub fn current_crl_update(&self) -> Result<relvo_proto::v1::CrlUpdate, ApiError> {
        Ok(self
            .sign_current(&self.snapshot_state(), Utc::now().timestamp())?
            .crl_update)
    }

    /// Current crypto-verifier snapshot, freshly signed.
    pub fn current_snapshot(&self) -> Result<relvo_crypto::crl::CrlSnapshot, ApiError> {
        Ok(self
            .sign_current(&self.snapshot_state(), Utc::now().timestamp())?
            .snapshot)
    }
}
