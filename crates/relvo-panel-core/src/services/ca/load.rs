//! CA material loading/generation: unwrap the stored
//! root + panel keys under the local master key, or generate and
//! persist them on first use.

use super::storage;
use super::{
    ActiveModelTrait, ApiError, Arc, CaService, DatabaseConnection, Mutex, Path, PersistedState,
    ROOT_CA_COMMON_NAME, RootCa, RootPair, RwLock, Set, Utc, Uuid, ca_store, crypto_err,
    hex_decode, hex_encode, store_aad,
};
use relvo_crypto::Zeroizing;
use sea_orm::EntityTrait;

/// Load both roots from the same row. Only NULL means no rotation in progress.
fn load_retiring_root(
    text: Option<&str>,
    master_key: &[u8; 32],
    epoch: &str,
) -> Result<Option<Arc<RootCa>>, ApiError> {
    let Some(text) = text else {
        return Ok(None);
    };
    let doc: serde_json::Value = serde_json::from_str(text).map_err(|_| crypto_err())?;
    let pem = doc
        .get("pem")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(crypto_err)?;
    let wrapped_hex = doc
        .get("wrapped_hex")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(crypto_err)?;
    let wrapped = hex_decode(wrapped_hex).ok_or_else(crypto_err)?;
    let meta = store_aad(epoch);
    let key_der = relvo_crypto::aead::decrypt_ca_key(master_key, &meta, &wrapped)
        .map_err(|_| crypto_err())?;
    let root = RootCa::from_pem(pem, &key_der).map_err(|_| crypto_err())?;
    Ok(Some(Arc::new(root)))
}

impl CaService {
    /// Load encrypted CA material from `ca_store`, generating and
    /// persisting it on first use. `cluster_epoch` empty ⇒ reuse
    /// the stored epoch, or generate `epoch-<uuid>` on first load.
    pub async fn load_or_create(
        db: DatabaseConnection,
        secret_dir: &Path,
        cluster_epoch: &str,
    ) -> Result<Arc<Self>, ApiError> {
        let master_key = storage::load_or_create_master_key(secret_dir)?;
        let row = ca_store::Entity::find_by_id(1).one(&db).await?;
        let (root, retiring_root, panel_key, epoch, state) = match row {
            Some(row) if row.ca_cert_pem.is_some() && row.ca_key_wrapped_hex.is_some() => {
                let epoch = if cluster_epoch.is_empty() || cluster_epoch == row.cluster_epoch {
                    row.cluster_epoch.clone()
                } else {
                    return Err(ApiError::internal(
                        "cluster epoch does not match stored CA material",
                    ));
                };
                let meta = store_aad(&epoch);
                let wrapped = hex_decode(row.ca_key_wrapped_hex.as_deref().unwrap_or_default())
                    .ok_or_else(crypto_err)?;
                let key_der = relvo_crypto::aead::decrypt_ca_key(&master_key, &meta, &wrapped)
                    .map_err(|_| crypto_err())?;
                let root =
                    RootCa::from_pem(row.ca_cert_pem.as_deref().unwrap_or_default(), &key_der)
                        .map_err(|_| crypto_err())?;
                let panel_wrapped =
                    hex_decode(row.panel_key_wrapped_hex.as_deref().unwrap_or_default())
                        .ok_or_else(crypto_err)?;
                let panel_der =
                    relvo_crypto::aead::decrypt_ca_key(&master_key, &meta, &panel_wrapped)
                        .map_err(|_| crypto_err())?;
                let seed = storage::seed_from_pkcs8_der(&panel_der)?;
                let seed_hex = Zeroizing::new(hex_encode(&seed));
                let panel_key = relvo_crypto::ed25519::private_key_from_hex(&seed_hex)
                    .map_err(|_| crypto_err())?;
                let state = PersistedState {
                    crl_version: u64::try_from(row.crl_version).map_err(|_| crypto_err())?,
                    // Corrupt data must never become a signed empty CRL.
                    revoked: serde_json::from_str(&row.revoked_serials_json)
                        .map_err(|_| crypto_err())?,
                    issued: serde_json::from_str(&row.issued_serials_json)
                        .map_err(|_| crypto_err())?,
                };
                let retiring_root =
                    load_retiring_root(row.retiring_root_pem.as_deref(), &master_key, &epoch)?;
                (root, retiring_root, panel_key, epoch, state)
            }
            _ => {
                let epoch = if cluster_epoch.is_empty() {
                    format!("epoch-{}", Uuid::new_v4())
                } else {
                    cluster_epoch.to_owned()
                };
                let root =
                    RootCa::generate(ROOT_CA_COMMON_NAME, Utc::now()).map_err(|_| crypto_err())?;
                let panel_key =
                    relvo_crypto::ed25519::generate_keypair().map_err(|_| crypto_err())?;
                let meta = store_aad(&epoch);
                let root_wrapped =
                    relvo_crypto::aead::encrypt_ca_key(&master_key, &meta, &root.private_key_der())
                        .map_err(|_| crypto_err())?;
                let panel_der = Zeroizing::new(storage::pkcs8_der_from_seed(panel_key.as_bytes()));
                let panel_wrapped =
                    relvo_crypto::aead::encrypt_ca_key(&master_key, &meta, &panel_der)
                        .map_err(|_| crypto_err())?;
                let state = PersistedState::default();
                let model = ca_store::ActiveModel {
                    id: Set(1),
                    cluster_epoch: Set(epoch.clone()),
                    ca_cert_pem: Set(Some(root.certificate_pem())),
                    retiring_root_pem: Set(None),
                    ca_key_wrapped_hex: Set(Some(hex_encode(&root_wrapped))),
                    panel_pubkey_hex: Set(Some(relvo_crypto::ed25519::public_key_to_hex(
                        &panel_key.verifying_key(),
                    ))),
                    panel_key_wrapped_hex: Set(Some(hex_encode(&panel_wrapped))),
                    crl_version: Set(0),
                    revoked_serials_json: Set("[]".to_owned()),
                    issued_serials_json: Set("{}".to_owned()),
                    updated_at: Set(Utc::now()),
                };
                match row {
                    Some(_) => {
                        model.update(&db).await.map_err(|_| crypto_err())?;
                    }
                    None => {
                        model.insert(&db).await.map_err(|_| crypto_err())?;
                    }
                }
                (root, None, panel_key, epoch, state)
            }
        };
        let panel_verifying = panel_key.verifying_key();
        Ok(Arc::new(Self {
            db,
            roots: RwLock::new(RootPair::new(Arc::new(root), retiring_root)),
            master_key,
            panel_key,
            panel_verifying,
            cluster_epoch: epoch,
            state: Mutex::new(state),
            commit_lock: tokio::sync::Mutex::new(()),
            control_crl: std::sync::OnceLock::new(),
            changes: tokio::sync::watch::channel(()).0,
        }))
    }
}
