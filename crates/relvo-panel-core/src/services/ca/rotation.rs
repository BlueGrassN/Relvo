//! A transition first publishes both CAs with the current issuer first,
//! then swaps the order and issues new leaves, finally retiring the old CA.
use std::{collections::BTreeMap, sync::Arc};

use chrono::Utc;
use relvo_crypto::ca::{RootCa, dual_ca_bundle};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    ApiError, CaService, ROOT_CA_COMMON_NAME, ca_store, crypto_err, hex_encode, store_aad,
};
use crate::entity::node;
use crate::error::ErrorCode;
use crate::services::auth::sha256::sha256;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecondaryRoot {
    pub pem: String,
    pub wrapped_hex: String,
    pub staging: bool,
}

pub(super) struct RootPair {
    pub active: Arc<RootCa>,
    pub secondary: Option<Arc<RootCa>>,
    pub staging: bool,
    /// Acknowledgements are per generation. Require fresh, authenticated
    /// reports after a restart or restoration before removing any root.
    pub confirmed: BTreeMap<Uuid, (String, String)>,
}

impl RootPair {
    pub fn new(active: Arc<RootCa>, secondary: Option<Arc<RootCa>>, staging: bool) -> Self {
        Self {
            active,
            secondary,
            staging,
            confirmed: BTreeMap::new(),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<RootCa>> {
        std::iter::once(&self.active).chain(&self.secondary)
    }

    pub fn bundle(&self) -> String {
        dual_ca_bundle(&self.active, self.secondary.as_deref())
    }

    pub fn control_issuer(&self) -> &RootCa {
        if self.staging {
            &self.active
        } else {
            self.secondary.as_ref().unwrap_or(&self.active)
        }
    }

    pub fn phase(&self) -> RotationPhase {
        if self.staging {
            RotationPhase::Preparing
        } else if self.secondary.is_some() {
            RotationPhase::Renewing
        } else {
            RotationPhase::Stable
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RotationPhase {
    Stable,
    Preparing,
    Renewing,
}

#[derive(Clone, Copy, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RotationAction {
    Prepare,
    Activate,
    Complete,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RotationRequest {
    pub action: RotationAction,
    /// SHA-256 of the exact trust bundle returned by the last status read.
    pub generation: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RotationStatus {
    pub phase: RotationPhase,
    pub generation: String,
    pub active_sha256: String,
    pub secondary_sha256: Option<String>,
    pub enrolled: usize,
    pub waiting: Vec<Uuid>,
}

fn conflict() -> ApiError {
    ApiError::new(
        ErrorCode::Conflict,
        "CA rotation phase, generation or node readiness changed",
    )
}

impl CaService {
    #[must_use]
    pub fn root_cert_pem(&self) -> String {
        self.roots
            .read()
            .map(|r| r.active.certificate_pem())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn ca_bundle_pem(&self) -> String {
        self.roots.read().map(|r| r.bundle()).unwrap_or_default()
    }

    #[must_use]
    pub fn retiring_root_pem(&self) -> Option<String> {
        let roots = self.roots.read().ok()?;
        (!roots.staging)
            .then(|| roots.secondary.as_ref().map(|c| c.certificate_pem()))
            .flatten()
    }

    /// Trusted in-process callers may supply a generated root directly.
    /// The HTTP operator path always uses the guarded, phased workflow.
    pub async fn rotate_to(&self, new_root: Arc<RootCa>) -> Result<(), ApiError> {
        let _guard = self.commit_lock.lock().await;
        let old = self.roots.read().map_err(|_| crypto_err())?.active.clone();
        if old.certificate_der() == new_root.certificate_der() {
            return Err(ApiError::bad_request("new root is already the active root"));
        }
        self.install_locked(RootPair::new(new_root, Some(old), false))
            .await
    }

    pub async fn rotation_status(&self) -> Result<RotationStatus, ApiError> {
        let _guard = self.commit_lock.lock().await;
        self.status_locked().await
    }

    async fn status_locked(&self) -> Result<RotationStatus, ApiError> {
        let nodes = node::Entity::find().all(&self.db).await?;
        let roots = self.roots.read().map_err(|_| crypto_err())?;
        let state = self.state.lock().map_err(|_| crypto_err())?;
        let mut waiting = Vec::new();
        let mut enrolled = 0;
        for node in nodes {
            if node.origin != "local" || node.ed25519_pubkey.is_empty() {
                continue;
            }
            enrolled += 1;
            if roots.secondary.is_some()
                && !roots
                    .confirmed
                    .get(&node.id)
                    .is_some_and(|(serial, pubkey)| {
                        *pubkey == node.ed25519_pubkey
                            && !state.revoked.contains(serial)
                            && state
                                .issued
                                .get(serial)
                                .and_then(|row| row.split_once('|'))
                                .is_some_and(|(owner, expiry)| {
                                    owner == node.id.to_string()
                                        && expiry
                                            .parse::<i64>()
                                            .is_ok_and(|e| e > Utc::now().timestamp())
                                })
                    })
            {
                waiting.push(node.id);
            }
        }
        waiting.sort_unstable();
        let fingerprint = |ca: &RootCa| hex_encode(&sha256(ca.certificate_der().as_ref()));
        Ok(RotationStatus {
            phase: roots.phase(),
            generation: hex_encode(&sha256(roots.bundle().as_bytes())),
            active_sha256: fingerprint(&roots.active),
            secondary_sha256: roots.secondary.as_deref().map(fingerprint),
            enrolled,
            waiting,
        })
    }

    pub async fn advance_rotation(
        &self,
        request: RotationRequest,
    ) -> Result<RotationStatus, ApiError> {
        let _guard = self.commit_lock.lock().await;
        let status = self.status_locked().await?;
        if request.generation != status.generation || !status.waiting.is_empty() {
            return Err(conflict());
        }
        let next = {
            let roots = self.roots.read().map_err(|_| crypto_err())?;
            match (request.action, status.phase) {
                (RotationAction::Prepare, RotationPhase::Stable) => {
                    let next = RootCa::generate(ROOT_CA_COMMON_NAME, Utc::now())
                        .map_err(|_| crypto_err())?;
                    RootPair::new(roots.active.clone(), Some(Arc::new(next)), true)
                }
                (RotationAction::Activate, RotationPhase::Preparing) => RootPair::new(
                    roots.secondary.clone().ok_or_else(conflict)?,
                    Some(roots.active.clone()),
                    false,
                ),
                (RotationAction::Complete, RotationPhase::Renewing) => {
                    RootPair::new(roots.active.clone(), None, false)
                }
                _ => return Err(conflict()),
            }
        };
        self.install_locked(next).await?;
        self.status_locked().await
    }

    async fn install_locked(&self, next: RootPair) -> Result<(), ApiError> {
        let meta = store_aad(&self.cluster_epoch);
        let seal = |root: &RootCa| {
            relvo_crypto::aead::encrypt_ca_key(&self.master_key, &meta, &root.private_key_der())
                .map(|wrapped| hex_encode(&wrapped))
                .map_err(|_| crypto_err())
        };
        let secondary = next
            .secondary
            .as_ref()
            .map(|root| {
                serde_json::to_string(&SecondaryRoot {
                    pem: root.certificate_pem(),
                    wrapped_hex: seal(root)?,
                    staging: next.staging,
                })
                .map_err(|_| crypto_err())
            })
            .transpose()?;
        ca_store::ActiveModel {
            id: Set(1),
            ca_cert_pem: Set(Some(next.active.certificate_pem())),
            ca_key_wrapped_hex: Set(Some(seal(&next.active)?)),
            retiring_root_pem: Set(secondary),
            updated_at: Set(Utc::now()),
            ..Default::default()
        }
        .update(&self.db)
        .await
        .map_err(|_| crypto_err())?;
        tracing::info!(phase=?next.phase(), "CA rotation committed");
        *self.roots.write().map_err(|_| crypto_err())? = next;
        self.changes.send_replace(());
        Ok(())
    }
}
