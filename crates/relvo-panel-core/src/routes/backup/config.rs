//! Backup config wire DTOs.
//!
//! The request mirrors the frontend types
//! (`web/src/features/backup/api.ts`): scheduler cadence plus
//! per-sink routing with write-only secrets (absent/blank =
//! keep the stored secret). Extra field `passphrase` (write-only)
//! stores the scheduled-backup / push-now passphrase sealed at
//! rest; it has no read-back beyond `has_backup_passphrase`.
//!
//! The read view NEVER carries secret values: sinks expose
//! presence (`has_*` / `configured`) plus non-secret routing,
//! mirroring the notify-config redaction precedent.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::dto::SecretString;
use crate::entity::backup_config;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SchedulerInput {
    pub interval_secs: i64,
    pub run_on_start: bool,
    pub keep_last: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TgInput {
    pub enabled: bool,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, write_only)]
    pub bot_token: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct S3Input {
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, write_only)]
    pub secret_access_key: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_style: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WebdavInput {
    pub enabled: bool,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, write_only)]
    pub password: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_http: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<i64>,
}

/// Full config PUT body. `scheduler` always replaces; a sink
/// section present replaces that sink's routing (the frontend
/// always sends every section); an absent section keeps the
/// stored sink untouched. Secret fields absent or blank keep
/// the stored secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupConfigRequest {
    pub scheduler: SchedulerInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, write_only)]
    pub passphrase: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram: Option<TgInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<S3Input>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav: Option<WebdavInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SchedulerView {
    pub interval_secs: i64,
    pub run_on_start: bool,
    pub keep_last: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct TgView {
    /// True when a bot token is stored (secret presence only).
    pub configured: bool,
    pub enabled: bool,
    pub has_bot_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    pub timeout_secs: i64,
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "presence + enable flags per sink"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct S3View {
    /// True when a secret key is stored (secret presence only).
    pub configured: bool,
    pub enabled: bool,
    pub has_secret_access_key: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    pub path_style: bool,
    pub timeout_secs: i64,
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "presence + enable flags per sink"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct WebdavView {
    /// True when a password is stored (secret presence only).
    pub configured: bool,
    pub enabled: bool,
    pub has_password: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub allow_http: bool,
    pub timeout_secs: i64,
}

/// Redacted config read view returned by GET and PUT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BackupConfigView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run: Option<crate::backup::scheduler::status::ScheduledBackupStatus>,
    pub scheduler: SchedulerView,
    pub telegram: TgView,
    pub s3: S3View,
    pub webdav: WebdavView,
    pub has_backup_passphrase: bool,
}

pub(super) fn row_to_view(row: &backup_config::Model) -> BackupConfigView {
    let non_blank = |v: &Option<String>| v.as_ref().is_some_and(|s| !s.trim().is_empty());
    BackupConfigView {
        last_run: None,
        scheduler: SchedulerView {
            interval_secs: row.scheduler_interval_secs,
            run_on_start: row.scheduler_run_on_start,
            keep_last: row.scheduler_keep_last,
        },
        telegram: TgView {
            configured: non_blank(&row.tg_bot_token_enc),
            enabled: row.tg_enabled,
            has_bot_token: non_blank(&row.tg_bot_token_enc),
            chat_id: row.tg_chat_id.clone(),
            api_base: row.tg_api_base.clone(),
            timeout_secs: row.tg_timeout_secs,
        },
        s3: S3View {
            configured: non_blank(&row.s3_secret_enc),
            enabled: row.s3_enabled,
            has_secret_access_key: non_blank(&row.s3_secret_enc),
            endpoint: row.s3_endpoint.clone(),
            bucket: row.s3_bucket.clone(),
            prefix: row.s3_prefix.clone(),
            region: row.s3_region.clone(),
            access_key_id: row.s3_access_key_id.clone(),
            path_style: row.s3_path_style,
            timeout_secs: row.s3_timeout_secs,
        },
        webdav: WebdavView {
            configured: non_blank(&row.webdav_password_enc),
            enabled: row.webdav_enabled,
            has_password: non_blank(&row.webdav_password_enc),
            base_url: row.webdav_base_url.clone(),
            username: row.webdav_username.clone(),
            allow_http: row.webdav_allow_http,
            timeout_secs: row.webdav_timeout_secs,
        },
        has_backup_passphrase: non_blank(&row.backup_passphrase_enc),
    }
}
