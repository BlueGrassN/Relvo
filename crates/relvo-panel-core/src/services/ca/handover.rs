//! Only acknowledge an installed bundle on the currently authenticated node.
//! A report of queued delivery alone cannot authorize removal of a trust anchor.
use super::{ApiError, CaService, crypto_err};
use crate::entity::node;
use crate::services::auth::sha256::sha256;
use relvo_crypto::{ca::verify_control_node, crl::certificate_serial_hex, ed25519};
use relvo_proto::v1::{CaRotation, CertRenewResponse};
use sea_orm::EntityTrait;
use uuid::Uuid;

fn denied() -> ApiError {
    ApiError::unauthorized("invalid CA handover report")
}

impl CaService {
    pub(crate) async fn handle_rotation(
        &self,
        id: Uuid,
        request_id: &str,
        report: &CaRotation,
    ) -> Result<Option<CaRotation>, ApiError> {
        if report.node_id != id.to_string()
            || report.cluster_epoch != self.cluster_epoch
            || request_id.len() != 36
            || Uuid::parse_str(request_id).is_err()
            || report.leaf_der.len() > 16 * 1024
            || report.trust_sha256.len() != 32
            || !report.request_id.is_empty()
            || !report.panel_signature.is_empty()
            || !report.ca_bundle_pem.is_empty()
            || report.renewal.is_some()
        {
            return Err(denied());
        }
        // Steady-state heartbeats do not need a DB lookup. This path never
        // records a confirmation or issues a certificate.
        {
            let roots = self.roots.read().map_err(|_| crypto_err())?;
            if roots.secondary.is_none() && report.trust_sha256 == sha256(roots.bundle().as_bytes())
            {
                return Ok(None);
            }
        }
        let _guard = self.commit_lock.lock().await;
        let leaf = &report.leaf_der;
        let serial = certificate_serial_hex(leaf).map_err(|_| denied())?;
        let now = chrono::Utc::now().timestamp();
        let expiry = {
            let state = self.state.lock().map_err(|_| crypto_err())?;
            let (owner, expiry) = state
                .issued
                .get(&serial)
                .and_then(|s| s.split_once('|'))
                .ok_or_else(denied)?;
            let expiry = expiry.parse::<i64>().map_err(|_| denied())?;
            if owner != report.node_id || expiry <= now || state.revoked.contains(&serial) {
                return Err(denied());
            }
            expiry
        };
        let node = node::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .ok_or_else(denied)?;
        let key = ed25519::public_key_from_hex(&node.ed25519_pubkey).map_err(|_| denied())?;
        verify_control_node(leaf, *id.as_bytes(), &key).map_err(|_| denied())?;
        let (bundle, renew) = {
            let mut roots = self.roots.write().map_err(|_| crypto_err())?;
            let active = roots
                .active
                .signed_control_leaf(leaf)
                .map_err(|_| denied())?;
            if !active
                && (roots.staging
                    || !roots
                        .secondary
                        .as_ref()
                        .is_some_and(|old| old.signed_control_leaf(leaf).unwrap_or(false)))
            {
                return Err(denied());
            }
            let bundle = roots.bundle();
            if active && report.trust_sha256 == sha256(bundle.as_bytes()) {
                if roots.secondary.is_some() {
                    roots.confirmed.insert(id, (serial, node.ed25519_pubkey));
                }
                return Ok(None);
            }
            roots.confirmed.remove(&id);
            (bundle, !active)
        };
        let renewal = if renew {
            // Never ask a node to replace an unexpired leaf with an equal
            // or shorter lifetime, even for a same-second rotation.
            if expiry >= now + chrono::Duration::days(super::NODE_CERT_LIFETIME_DAYS).num_seconds()
            {
                return Ok(None);
            }
            let cert = self
                .issue_locked(id, &[], &[], &node.ed25519_pubkey)
                .await?;
            Some(CertRenewResponse {
                cert_pem: cert.cert_pem,
                ca_bundle_pem: cert.ca_bundle_pem,
                expires_at_unix: cert.expires_at_unix,
                crl_signed_payload: self.current_crl_update()?.panel_signature,
            })
        } else {
            None
        };
        let mut response = CaRotation {
            node_id: id.to_string(),
            cluster_epoch: self.cluster_epoch.clone(),
            request_id: request_id.to_owned(),
            trust_sha256: report.trust_sha256.clone(),
            ca_bundle_pem: bundle,
            renewal,
            ..Default::default()
        };
        response.panel_signature =
            ed25519::sign(&self.panel_key, &response.signed_bytes()).to_vec();
        Ok(Some(response))
    }
}
