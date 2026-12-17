//! Singleton backup configuration row (`backup_config`, migration
//! `m0042_backup_config`).
//!
//! Holds the scheduler cadence and the three off-site sink
//! definitions (`Telegram` / `S3` / `WebDAV`) behind the super-admin
//! backup HTTP routes. Secret material (bot token, S3 secret,
//! `WebDAV` password, scheduled-backup passphrase) is stored only
//! as AEAD-sealed blobs (`*_enc`, sealed under the host CA master
//! key — see `routes::backup`) and is redacted in `Debug`; the
//! read views expose presence booleans only.

use chrono::{DateTime, Utc};
use sea_orm::entity::prelude::*;
use std::fmt;

#[allow(
    clippy::struct_excessive_bools,
    reason = "one enable flag per independent sink plus scheduler flag"
)]
#[derive(Clone, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "backup_config")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: i32,
    pub scheduler_interval_secs: i64,
    pub scheduler_run_on_start: bool,
    pub scheduler_keep_last: i64,
    pub backup_passphrase_enc: Option<String>,
    pub tg_enabled: bool,
    pub tg_chat_id: Option<String>,
    pub tg_api_base: Option<String>,
    pub tg_timeout_secs: i64,
    pub tg_bot_token_enc: Option<String>,
    pub s3_enabled: bool,
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_prefix: Option<String>,
    pub s3_region: Option<String>,
    pub s3_access_key_id: Option<String>,
    pub s3_secret_enc: Option<String>,
    pub s3_path_style: bool,
    pub s3_timeout_secs: i64,
    pub webdav_enabled: bool,
    pub webdav_base_url: Option<String>,
    pub webdav_username: Option<String>,
    pub webdav_password_enc: Option<String>,
    pub webdav_allow_http: bool,
    pub webdav_timeout_secs: i64,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("backup_config::Model")
            .field("id", &self.id)
            .field("scheduler_interval_secs", &self.scheduler_interval_secs)
            .field("scheduler_run_on_start", &self.scheduler_run_on_start)
            .field("scheduler_keep_last", &self.scheduler_keep_last)
            .field("backup_passphrase_enc", &"[REDACTED]")
            .field("tg_enabled", &self.tg_enabled)
            .field("tg_chat_id", &self.tg_chat_id)
            .field("tg_api_base", &self.tg_api_base)
            .field("tg_timeout_secs", &self.tg_timeout_secs)
            .field("tg_bot_token_enc", &"[REDACTED]")
            .field("s3_enabled", &self.s3_enabled)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_bucket", &self.s3_bucket)
            .field("s3_prefix", &self.s3_prefix)
            .field("s3_region", &self.s3_region)
            .field("s3_access_key_id", &self.s3_access_key_id)
            .field("s3_secret_enc", &"[REDACTED]")
            .field("s3_path_style", &self.s3_path_style)
            .field("s3_timeout_secs", &self.s3_timeout_secs)
            .field("webdav_enabled", &self.webdav_enabled)
            .field("webdav_base_url", &self.webdav_base_url)
            .field("webdav_username", &self.webdav_username)
            .field("webdav_password_enc", &"[REDACTED]")
            .field("webdav_allow_http", &self.webdav_allow_http)
            .field("webdav_timeout_secs", &self.webdav_timeout_secs)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
