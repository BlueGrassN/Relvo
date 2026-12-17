//! The persisted active and retiring roots form one trust generation.
//! A reader must never observe a mixture of two consecutive rotations.

use std::sync::Arc;

use relvo_crypto::ca::{RootCa, dual_ca_bundle};
use sea_orm::{ActiveModelTrait, Set};

use super::{ApiError, CaService, ca_store, crypto_err, hex_encode, store_aad};

pub(super) struct RootPair {
    pub active: Arc<RootCa>,
    /// The previous root and sealed key survive restart in the CA store.
    pub retiring: Option<Arc<RootCa>>,
}

impl RootPair {
    pub fn new(active: Arc<RootCa>, retiring: Option<Arc<RootCa>>) -> Self {
        Self { active, retiring }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<RootCa>> {
        std::iter::once(&self.active).chain(&self.retiring)
    }

    pub fn bundle(&self) -> String {
        dual_ca_bundle(&self.active, self.retiring.as_deref())
    }
}

impl CaService {
    #[must_use]
    pub fn root_cert_pem(&self) -> String {
        self.roots
            .read()
            .map(|r| r.active.certificate_pem())
            .unwrap_or_default()
    }

    /// Enrollment and renewal send both roots during the overlap.
    #[must_use]
    pub fn ca_bundle_pem(&self) -> String {
        self.roots.read().map(|r| r.bundle()).unwrap_or_default()
    }

    /// Retiring root certificate PEM, when a rotation is in flight.
    #[must_use]
    pub fn retiring_root_pem(&self) -> Option<String> {
        self.roots
            .read()
            .ok()?
            .retiring
            .as_deref()
            .map(RootCa::certificate_pem)
    }

    /// Rotate the active root: the current root becomes the
    /// retiring root (persisted alongside its master-sealed key in
    /// `ca_store.retiring_root_pem`) and `new_root` becomes the
    /// only issuer for new node certs. The pair (new active cert +
    /// wrapped key, retiring JSON) persists in one statement BEFORE
    /// the in-memory swap, serialized against CRL commits by the
    /// commit lock. Operators and tests invoke this service method
    /// directly. There is no HTTP rotation endpoint.
    pub async fn rotate_to(&self, new_root: Arc<RootCa>) -> Result<(), ApiError> {
        let _guard = self.commit_lock.lock().await;
        let old_root = self.roots.read().map_err(|_| crypto_err())?.active.clone();
        if old_root.certificate_pem() == new_root.certificate_pem() {
            return Err(ApiError::bad_request("new root is already the active root"));
        }
        let meta = store_aad(&self.cluster_epoch);
        let old_wrapped = relvo_crypto::aead::encrypt_ca_key(
            &self.master_key,
            &meta,
            &old_root.private_key_der(),
        )
        .map_err(|_| crypto_err())?;
        let retiring_json = serde_json::json!({
            "pem": old_root.certificate_pem(),
            "wrapped_hex": hex_encode(&old_wrapped),
        })
        .to_string();
        let new_wrapped = relvo_crypto::aead::encrypt_ca_key(
            &self.master_key,
            &meta,
            &new_root.private_key_der(),
        )
        .map_err(|_| crypto_err())?;
        ca_store::ActiveModel {
            id: Set(1),
            ca_cert_pem: Set(Some(new_root.certificate_pem())),
            ca_key_wrapped_hex: Set(Some(hex_encode(&new_wrapped))),
            retiring_root_pem: Set(Some(retiring_json)),
            updated_at: Set(chrono::Utc::now()),
            ..Default::default()
        }
        .update(&self.db)
        .await
        .map_err(|_| crypto_err())?;
        *self.roots.write().map_err(|_| crypto_err())? = RootPair::new(new_root, Some(old_root));
        self.changes.send_replace(());
        tracing::warn!(
            outcome = "ca_root_rotated",
            "CA root rotation installed; retiring root kept for dual bundle"
        );
        Ok(())
    }
}
