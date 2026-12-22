//! Keep the snapshot, trust bundle and all private keys in one generation.
//! Even on a different host, the old root must still be able to sign the
//! private control listener until every enrolled node knows the new root.
use super::crypto::{StagedCa, rewrap_stored};
use super::{bad, epoch_from_metadata, internal, sqlite::ca_store_aad};
use crate::entity::ca_store;
use crate::error::ApiError;
use crate::services::auth::sha256::{hex_decode, hex_encode};
use crate::services::ca::rotation::SecondaryRoot as Retiring;
use relvo_crypto::{Zeroizing, aead, ca::RootCa};
use sea_orm::{DatabaseConnection, EntityTrait};

fn invalid() -> ApiError {
    bad("backup CA material does not match database")
}

fn retiring(row: &ca_store::Model) -> Result<Option<Retiring>, ApiError> {
    row.retiring_root_pem
        .as_deref()
        .map(|text| serde_json::from_str(text).map_err(|_| invalid()))
        .transpose()
}

fn root_key(
    master: &[u8; 32],
    aad: &[u8],
    sealed: &[u8],
    pem: &str,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let der = aead::decrypt_ca_key(master, aad, sealed).map_err(|_| invalid())?;
    RootCa::from_pem(pem, &der).map_err(|_| invalid())?;
    Ok(der)
}

pub(super) fn export(
    row: &ca_store::Model,
    master: &[u8; 32],
    pass: &[u8],
    metadata: &[u8],
) -> Result<[Vec<u8>; 3], ApiError> {
    let aad = ca_store_aad(&row.cluster_epoch);
    let decode = |value: &Option<String>| value.as_deref().and_then(hex_decode).ok_or_else(invalid);
    let sealed_root = decode(&row.ca_key_wrapped_hex)?;
    let active = row.ca_cert_pem.as_deref().ok_or_else(invalid)?;
    root_key(master, &aad, &sealed_root, active)?;
    let sealed_panel = decode(&row.panel_key_wrapped_hex)?;
    let panel = aead::decrypt_ca_key(master, &aad, &sealed_panel).map_err(|_| invalid())?;
    if Some(super::sqlite::panel_pubkey_hex(&panel)?) != row.panel_pubkey_hex {
        return Err(invalid());
    }
    let wrap = |sealed: &[u8]| rewrap_stored(master, pass, metadata, &aad, sealed);
    let old = if let Some(old) = retiring(row)? {
        let sealed = hex_decode(&old.wrapped_hex).ok_or_else(invalid)?;
        if old.pem == active {
            return Err(invalid());
        }
        root_key(master, &aad, &sealed, &old.pem)?;
        wrap(&sealed)?
    } else {
        Vec::new()
    };
    Ok([wrap(&sealed_root)?, wrap(&sealed_panel)?, old])
}

/// Only sealed database values leave this module. A staged SQL commit and
/// the switch journal can be separated by a crash. Accept that exact epoch
/// on retry, never another backup's identity.
pub(super) struct ActivatedKeys {
    pub root: String,
    pub panel: String,
    pub retiring: Option<String>,
}

impl StagedCa {
    pub(super) fn check_row(
        &self,
        row: &ca_store::Model,
        master: &[u8; 32],
        retry_epoch: Option<&str>,
    ) -> Result<ActivatedKeys, ApiError> {
        let epoch = epoch_from_metadata(&self.metadata)?;
        if (row.cluster_epoch != epoch && Some(row.cluster_epoch.as_str()) != retry_epoch)
            || row.ca_cert_pem.as_ref() != Some(&self.cert_pem)
        {
            return Err(invalid());
        }
        let aad = ca_store_aad(retry_epoch.unwrap_or(&epoch));
        let seal = |der: &[u8]| {
            aead::encrypt_ca_key(master, &aad, der)
                .map(|sealed| hex_encode(&sealed))
                .map_err(|_| internal("CA activation wrap failed"))
        };
        let active = root_key(master, &self.metadata, &self.root_rvck1, &self.cert_pem)?;
        let panel = aead::decrypt_ca_key(master, &self.metadata, &self.panel_rvck1)
            .map_err(|_| invalid())?;
        if Some(super::sqlite::panel_pubkey_hex(&panel)?) != row.panel_pubkey_hex {
            return Err(invalid());
        }
        let retiring = match (retiring(row)?, self.retiring_rvck1.is_empty()) {
            (None, true) => None,
            (Some(mut previous), false) if previous.pem != self.cert_pem => {
                let old = root_key(master, &self.metadata, &self.retiring_rvck1, &previous.pem)?;
                previous.wrapped_hex = seal(&old)?;
                Some(serde_json::to_string(&previous).map_err(|_| invalid())?)
            }
            _ => return Err(invalid()),
        };
        Ok(ActivatedKeys {
            root: seal(&active)?,
            panel: seal(&panel)?,
            retiring,
        })
    }
}

pub(super) async fn stored(db: &DatabaseConnection) -> Result<ca_store::Model, ApiError> {
    ca_store::Entity::find_by_id(1)
        .one(db)
        .await
        .map_err(|_| invalid())?
        .ok_or_else(invalid)
}

#[cfg(test)]
#[path = "../../tests/backup/retiring_ca_v1.rs"]
mod tests;
