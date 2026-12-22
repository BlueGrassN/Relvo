//! Rewrap scheduled credentials inside the private snapshot. Source and
//! destination master keys never enter the archive. Each envelope is bound
//! to its field and the archive's authenticated epoch. Plaintext never goes
//! through SQLite or a diagnostic string.
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use relvo_crypto::{Zeroizing, aead};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};

use super::{activate::checkpoint_fully, bad, internal, sqlite::open_existing};
use crate::{
    entity::backup_config,
    error::ApiError,
    routes::backup::{secrets, store::CONFIG_ROW_ID},
    services::auth::sha256::hex_encode,
};

pub(super) enum Direction {
    Export,
    Restore,
}

struct Envelopes<'a> {
    host: Zeroizing<String>,
    archive: &'a [u8],
    epoch: &'a str,
    direction: Direction,
}

impl Envelopes<'_> {
    fn rewrap(&self, name: &str, encoded: Option<&str>) -> Result<Option<String>, ApiError> {
        let Some(encoded) = encoded else {
            return Ok(None);
        };
        let host = secrets::metadata(name);
        let archive = format!("relvo-backup-config-archive-v1|{}|{name}", self.epoch);
        let local = (self.host.as_bytes(), host.as_slice());
        let portable = (self.archive, archive.as_bytes());
        let ((from, from_label), (to, to_label)) = match self.direction {
            Direction::Export => (local, portable),
            Direction::Restore => (portable, local),
        };
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| bad("invalid backup credential"))?;
        let plain = aead::decrypt_backup(from, from_label, &bytes)
            .map_err(|_| bad("invalid backup credential"))?;
        let sealed = aead::encrypt_backup(to, to_label, &plain)
            .map_err(|_| internal("backup credential wrap failed"))?;
        Ok(Some(STANDARD.encode(sealed)))
    }

    fn convert(&self, row: &backup_config::Model) -> Result<backup_config::ActiveModel, ApiError> {
        Ok(backup_config::ActiveModel {
            id: Set(row.id),
            backup_passphrase_enc: Set(
                self.rewrap("backup_passphrase", row.backup_passphrase_enc.as_deref())?
            ),
            tg_bot_token_enc: Set(self.rewrap("tg_bot_token", row.tg_bot_token_enc.as_deref())?),
            s3_secret_enc: Set(self.rewrap("s3_secret", row.s3_secret_enc.as_deref())?),
            webdav_password_enc: Set(
                self.rewrap("webdav_password", row.webdav_password_enc.as_deref())?
            ),
            ..Default::default()
        })
    }
}

/// Only called after checking the exact schema on the standalone snapshot.
/// Compute all envelopes before the single write, then checkpoint the image.
pub(super) async fn rewrap(
    snapshot: &Path,
    master: &[u8; 32],
    passphrase: &[u8],
    epoch: &str,
    direction: Direction,
) -> Result<(), ApiError> {
    let db = open_existing(snapshot).await?;
    let row = backup_config::Entity::find_by_id(CONFIG_ROW_ID)
        .one(&db)
        .await?;
    if let Some(row) = row {
        // A full schedule needs eight password-based operations. Keep them
        // serial and off the runtime workers serving agents. The blocking
        // task never owns a database handle or a snapshot path.
        let host = Zeroizing::new(hex_encode(master));
        let archive = Zeroizing::new(passphrase.to_vec());
        let epoch = epoch.to_owned();
        let converted = tokio::task::spawn_blocking(move || {
            Envelopes {
                host,
                archive: &archive,
                epoch: &epoch,
                direction,
            }
            .convert(&row)
        })
        .await
        .map_err(|_| internal("backup credential worker failed"))??;
        converted.update(&db).await?;
        checkpoint_fully(&db).await?;
    }
    db.close()
        .await
        .map_err(|_| internal("backup credential store close failed"))
}
