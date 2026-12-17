//! `ca_store` singleton entity (encrypted CA material; migration
//! `m0004_ca_storage`). Wrapped-key columns are AEAD ciphertext;
//! `Debug` redacts them regardless.

use chrono::{DateTime, Utc};
use sea_orm::entity::prelude::*;
use std::fmt;

#[derive(Clone, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "ca_store")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: i32,
    pub cluster_epoch: String,
    pub ca_cert_pem: Option<String>,
    pub ca_key_wrapped_hex: Option<String>,
    /// Certificate and sealed key retained during an active root rotation.
    pub retiring_root_pem: Option<String>,
    pub panel_pubkey_hex: Option<String>,
    pub panel_key_wrapped_hex: Option<String>,
    pub crl_version: i64,
    pub revoked_serials_json: String,
    pub issued_serials_json: String,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ca_store::Model")
            .field("id", &self.id)
            .field("cluster_epoch", &self.cluster_epoch)
            .field("ca_cert_pem", &self.ca_cert_pem)
            .field("ca_key_wrapped_hex", &"[REDACTED]")
            .field("retiring_root_pem", &"[REDACTED]")
            .field("panel_pubkey_hex", &self.panel_pubkey_hex)
            .field("panel_key_wrapped_hex", &"[REDACTED]")
            .field("crl_version", &self.crl_version)
            .field("revoked_serials_json", &self.revoked_serials_json)
            .field("issued_serials_json", &self.issued_serials_json)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
