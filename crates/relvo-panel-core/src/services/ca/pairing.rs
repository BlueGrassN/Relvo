use super::{ApiError, CaService};

impl CaService {
    /// Local extension boundary. Never expose this method as a remote
    /// signing oracle. The caller builds typed messages containing the
    /// enrolled subject, this panel key and the current cluster epoch.
    pub fn sign_peer_binding(&self, bytes: &[u8]) -> Result<Vec<u8>, ApiError> {
        const TAGS: [&[u8]; 5] = [
            b"relvo-peer-extension-v1\n",
            b"relvo-peer-invite-v1\n",
            b"relvo-peer-offer-v1\n",
            b"relvo-peer-confirm-v1\n",
            b"relvo-peer-withdraw-v1\n",
        ];
        if bytes.len() > 512 * 1024 || !TAGS.iter().any(|tag| bytes.starts_with(tag)) {
            return Err(ApiError::bad_request("invalid peer message domain"));
        }
        Ok(relvo_crypto::ed25519::sign(&self.panel_key, bytes).to_vec())
    }
}

impl CaService {
    /// Check this approved identity against the live issuance ledger. A CRL
    /// update affecting any *other* node leaves existing agreements intact.
    pub fn peer_identity_current(
        &self,
        id: uuid::Uuid,
        approved: &relvo_proto::v1::CrlUpdate,
    ) -> Result<bool, ApiError> {
        if approved.cluster_epoch != self.cluster_epoch() {
            return Ok(false);
        }
        let owner = id.to_string();
        let now = chrono::Utc::now().timestamp();
        let mut live = false;
        let state = self.state.lock().map_err(|_| super::crypto_err())?;
        if approved.crl_version > state.crl_version {
            return Ok(false);
        }
        for (serial, entry) in &state.issued {
            let Some((node, expiry)) = entry.split_once('|') else {
                continue;
            };
            if node != owner {
                continue;
            }
            if state.revoked.contains(serial) {
                if !approved.revoked_serial_hex.contains(serial) {
                    return Ok(false);
                }
            } else if expiry.parse::<i64>().is_ok_and(|t| t > now) {
                live = true;
            }
        }
        Ok(live)
    }
}
