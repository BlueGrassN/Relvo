//! Private WSS certificate issuance and binding of the TLS-authenticated node
//! to the enrollment ledger. No private key material leaves the crypto types.

use std::sync::{Arc, Weak};

use chrono::Utc;
use relvo_crypto::ca::{NodeCertificate, RootCa, verify_control_node};
use relvo_crypto::crl::{CrlVerifier, certificate_serial_hex};
use relvo_crypto::ed25519::VerifyingKey;
use tokio::sync::watch;
use uuid::Uuid;

use super::{CaService, crypto_err};
use crate::error::ApiError;

impl CaService {
    pub fn control_identity(&self, host: &str) -> Result<NodeCertificate, ApiError> {
        self.control_credentials(host).map(|(leaf, _)| leaf)
    }

    /// Pre-rotation agents know the previous root only. New enrollments
    /// receive both roots. Use their shared issuer for the server while it
    /// is in the persisted pair, and snapshot the matching client trust
    /// bundle under the same lock. Node issuance stays on the active root.
    pub fn control_credentials(&self, host: &str) -> Result<(NodeCertificate, String), ApiError> {
        self.control_credentials_during_move(host, None)
    }

    pub fn control_credentials_during_move(
        &self,
        host: &str,
        previous_host: Option<&str>,
    ) -> Result<(NodeCertificate, String), ApiError> {
        let roots = self.roots.read().map_err(|_| crypto_err())?;
        let issuer = roots.retiring.as_ref().unwrap_or(&roots.active);
        let leaf = issuer
            .issue_control_server_during_move(
                &self.master_key,
                &self.cluster_epoch,
                host,
                previous_host,
                Utc::now(),
            )
            .map_err(|error| {
                tracing::error!(%error, "control certificate issuance failed");
                crypto_err()
            })?;
        Ok((leaf, roots.bundle()))
    }

    // A handshake can complete against an older TLS configuration during
    // publication. Bind the peer to a current issuer without keeping its
    // signing key alive after retirement.
    fn control_issuer(&self, leaf: &[u8]) -> Result<Weak<RootCa>, ApiError> {
        let roots = self.roots.read().map_err(|_| crypto_err())?;
        for root in roots.iter() {
            if root.signed_control_leaf(leaf).map_err(|_| crypto_err())? {
                return Ok(Arc::downgrade(root));
            }
        }
        Err(ApiError::unauthorized("control issuer rejected"))
    }

    /// All TLS configurations (including in-flight generations) share the
    /// same verified CRL. Commit and refresh cannot publish out of order.
    pub async fn refresh_control_crl(&self) -> Result<Arc<CrlVerifier>, ApiError> {
        let _guard = self.commit_lock.lock().await;
        let crl = self
            .control_crl
            .get_or_init(|| Arc::new(CrlVerifier::new(self.panel_verifying)));
        let snapshot = {
            let state = self.state.lock().map_err(|_| crypto_err())?;
            self.sign_current(&state, Utc::now().timestamp())?.snapshot
        };
        crl.update(&snapshot).map_err(|error| {
            tracing::error!(%error, "control CRL verification failed");
            crypto_err()
        })?;
        Ok(crl.clone())
    }

    pub fn control_changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    fn active_owner(&self, serial: &str, issuer: &Weak<RootCa>) -> Result<Uuid, ApiError> {
        let denied = || ApiError::unauthorized("control certificate rejected");
        let roots = self.roots.read().map_err(|_| crypto_err())?;
        if !roots
            .iter()
            .any(|root| issuer.ptr_eq(&Arc::downgrade(root)))
        {
            return Err(denied());
        }
        let state = self.state.lock().map_err(|_| crypto_err())?;
        if state.revoked.contains(serial) {
            return Err(denied());
        }
        let (owner, expiry) = state
            .issued
            .get(serial)
            .and_then(|entry| entry.split_once('|'))
            .ok_or_else(denied)?;
        if expiry.parse::<i64>().map_err(|_| denied())? <= Utc::now().timestamp() {
            return Err(denied());
        }
        Uuid::parse_str(owner).map_err(|_| denied())
    }
}

/// A verified mTLS leaf from the private listener. Recheck revocation after
/// upgrade and whenever the durable CA state changes, including active sessions.
pub struct ControlPeer {
    ca: Arc<CaService>,
    leaf: Vec<u8>,
    serial: String,
    issuer: Weak<RootCa>,
    changes: watch::Receiver<()>,
    shutdown: watch::Receiver<bool>,
}

impl ControlPeer {
    pub fn from_tls(
        ca: Arc<CaService>,
        leaf: Vec<u8>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Self, ApiError> {
        let serial = certificate_serial_hex(&leaf).map_err(|_| crypto_err())?;
        let changes = ca.control_changes();
        let issuer = ca.control_issuer(&leaf)?;
        ca.active_owner(&serial, &issuer)?;
        Ok(Self {
            ca,
            leaf,
            serial,
            issuer,
            changes,
            shutdown,
        })
    }

    pub(crate) fn verify(&self, node: Uuid, key: &VerifyingKey) -> Result<(), &'static str> {
        if self.ca.active_owner(&self.serial, &self.issuer).ok() != Some(node)
            || *self.shutdown.borrow()
        {
            return Err("inactive_client_certificate");
        }
        verify_control_node(&self.leaf, *node.as_bytes(), key)
            .map_err(|_| "client_certificate_mismatch")
    }

    pub(crate) async fn closed(&mut self) {
        loop {
            tokio::select! {
                result = self.shutdown.wait_for(|value| *value) => {
                    if result.is_err() {
                        tracing::debug!("control shutdown channel closed");
                    }
                    return;
                }
                result = self.changes.changed() => {
                    if result.is_err() || self.ca.active_owner(&self.serial, &self.issuer).is_err() {
                        return;
                    }
                }
            }
        }
    }
}
