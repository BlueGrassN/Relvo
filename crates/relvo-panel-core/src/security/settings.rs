//! Security settings singleton (`security_setting`).
//!
//! Schema choice (documented on the migration): one singleton row
//! `id = 1` mirroring `system_meta`, holding the registration mode,
//! invite TTL, and **non-secret** alert routing. Alert secrets are
//! injected by the binary at runtime (see `notify_config`) and are
//! never written to this table.
//!
//! Registration modes: `admin_only` (default — accounts are created
//! by an admin; public registration is refused), `invite_only`
//! (public registration requires a valid one-time invite code),
//! `open` (public registration without an invite).

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::Utc;
use sea_orm::prelude::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    DbBackend, EntityTrait, QueryFilter, QuerySelect, Set,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::audit::{
    ACTION_ALERT_CONFIG_UPDATED, ACTION_REGISTRATION_MODE_CHANGED, ACTION_SETTINGS_UPDATED,
    AuditService, OUTCOME_SUCCESS,
};
use super::entities::security_setting;
pub use super::settings_patch::{SecuritySettingsPatch, validate_settings};
use crate::error::ApiError;
use crate::error::ErrorCode;
use crate::traits::AuthSubject;

pub const MODE_ADMIN_ONLY: &str = "admin_only";
pub const MODE_INVITE_ONLY: &str = "invite_only";
pub const MODE_OPEN: &str = "open";
pub const SETTINGS_ROW_ID: i32 = 1;
/// Invite TTL bounds (hours): 1 hour .. 30 days.
pub const MIN_INVITE_TTL_HOURS: i64 = 1;
pub const MAX_INVITE_TTL_HOURS: i64 = 720;
pub const DEFAULT_INVITE_TTL_HOURS: i64 = 168;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    AdminOnly,
    InviteOnly,
    Open,
}

impl RegistrationMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AdminOnly => MODE_ADMIN_ONLY,
            Self::InviteOnly => MODE_INVITE_ONLY,
            Self::Open => MODE_OPEN,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, ApiError> {
        match raw {
            MODE_ADMIN_ONLY => Ok(Self::AdminOnly),
            MODE_INVITE_ONLY => Ok(Self::InviteOnly),
            MODE_OPEN => Ok(Self::Open),
            _ => Err(ApiError::new(
                ErrorCode::ValidationFailed,
                "Invalid registration mode",
            )),
        }
    }
}

/// Non-secret security settings as exposed to admin APIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecuritySettings {
    pub registration_mode: RegistrationMode,
    pub invite_ttl_hours: i64,
    pub alert_tg_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_tg_chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_tg_api_base: Option<String>,
    pub alert_webhook_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_webhook_url: Option<String>,
    pub alert_smtp_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_host: Option<String>,
    pub alert_smtp_port: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_to: Option<String>,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            registration_mode: RegistrationMode::AdminOnly,
            invite_ttl_hours: DEFAULT_INVITE_TTL_HOURS,
            alert_tg_enabled: false,
            alert_tg_chat_id: None,
            alert_tg_api_base: None,
            alert_webhook_enabled: false,
            alert_webhook_url: None,
            alert_smtp_enabled: false,
            alert_smtp_host: None,
            alert_smtp_port: 587,
            alert_smtp_from: None,
            alert_smtp_to: None,
        }
    }
}

pub struct SecuritySettingsService {
    db: DatabaseConnection,
}

impl fmt::Debug for SecuritySettingsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecuritySettingsService")
            .field("db", &"[REDACTED]")
            .finish()
    }
}

impl SecuritySettingsService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Arc<Self> {
        Arc::new(Self { db })
    }

    /// Current settings; lazily inserts the singleton default row.
    pub async fn get(&self) -> Result<SecuritySettings, ApiError> {
        let row = self.ensure_row().await?;
        Ok(row_to_settings(&row))
    }

    /// Current registration mode (hot path for registration).
    pub async fn registration_mode(&self) -> Result<RegistrationMode, ApiError> {
        Ok(self.get().await?.registration_mode)
    }

    /// Serialize configuration changes and test reservations across panel processes.
    /// Callers must release this lock before attempting network delivery.
    pub(crate) async fn locked(&self) -> Result<(DatabaseTransaction, SecuritySettings), ApiError> {
        self.ensure_row().await?;
        let tx = crate::services::quota::begin_immediate(&self.db).await?;
        let mut query = security_setting::Entity::find_by_id(SETTINGS_ROW_ID);
        if tx.get_database_backend() == DbBackend::Postgres {
            query = query.lock_exclusive();
        }
        let row = query
            .one(&tx)
            .await?
            .ok_or_else(|| ApiError::internal("security settings unavailable"))?;
        Ok((tx, row_to_settings(&row)))
    }

    /// Apply a patch (validated), persist, and audit. Mode changes
    /// and alert-config changes get their dedicated action rows in
    /// addition to the generic settings row.
    pub async fn update(
        &self,
        actor: &AuthSubject,
        ip: Option<IpAddr>,
        patch: &SecuritySettingsPatch,
    ) -> Result<SecuritySettings, ApiError> {
        let (tx, current) = self.locked().await?;
        let next = super::settings_patch::apply_patch(&current, patch)?;
        Self::persist_patch(&tx, &next, patch).await?;
        Self::record_changes(&tx, actor, ip, &current, &next).await?;
        tx.commit().await?;
        Ok(next)
    }

    async fn record_changes(
        tx: &DatabaseTransaction,
        actor: &AuthSubject,
        ip: Option<IpAddr>,
        current: &SecuritySettings,
        next: &SecuritySettings,
    ) -> Result<(), ApiError> {
        let ip_s = ip.map(|v| v.to_string());
        if next.registration_mode != current.registration_mode {
            AuditService::record_in(
                tx,
                Some(actor.user_id),
                ACTION_REGISTRATION_MODE_CHANGED,
                None,
                None,
                ip_s.clone(),
                OUTCOME_SUCCESS,
                Some(serde_json::json!({
                    "from": current.registration_mode.as_str(),
                    "to": next.registration_mode.as_str(),
                })),
            )
            .await?;
        }
        let alert_changed = next.alert_tg_enabled != current.alert_tg_enabled
            || next.alert_tg_chat_id != current.alert_tg_chat_id
            || next.alert_tg_api_base != current.alert_tg_api_base
            || next.alert_webhook_enabled != current.alert_webhook_enabled
            || next.alert_webhook_url != current.alert_webhook_url
            || next.alert_smtp_enabled != current.alert_smtp_enabled
            || next.alert_smtp_host != current.alert_smtp_host
            || next.alert_smtp_port != current.alert_smtp_port
            || next.alert_smtp_from != current.alert_smtp_from
            || next.alert_smtp_to != current.alert_smtp_to;
        if alert_changed {
            AuditService::record_in(
                    tx,Some(actor.user_id),
                    ACTION_ALERT_CONFIG_UPDATED,
                    None,
                    None,
                    ip_s.clone(),
                    OUTCOME_SUCCESS,
                    Some(serde_json::json!({
                        "alert_tg_enabled": next.alert_tg_enabled,
                        "alert_webhook_enabled": next.alert_webhook_enabled,
                        "alert_smtp_enabled": next.alert_smtp_enabled,
                        "before":{"alert_tg_enabled":current.alert_tg_enabled,
                            "alert_webhook_enabled":current.alert_webhook_enabled,"alert_smtp_enabled":current.alert_smtp_enabled},
                        "after":{"alert_tg_enabled":next.alert_tg_enabled,
                            "alert_webhook_enabled":next.alert_webhook_enabled,"alert_smtp_enabled":next.alert_smtp_enabled},
                    })),
                )
                .await?;
        }
        AuditService::record_in(
                tx,Some(actor.user_id),
                ACTION_SETTINGS_UPDATED,
                None,
                None,
                ip_s,
                OUTCOME_SUCCESS,
                Some(serde_json::json!({
                    "registration_mode": next.registration_mode.as_str(),
                    "before":{"registration_mode":current.registration_mode.as_str(),"invite_ttl_hours":current.invite_ttl_hours},
                    "after":{"registration_mode":next.registration_mode.as_str(),"invite_ttl_hours":next.invite_ttl_hours},
                })),
            )
            .await?;
        Ok(())
    }

    async fn ensure_row(&self) -> Result<security_setting::Model, ApiError> {
        if let Some(row) = security_setting::Entity::find_by_id(SETTINGS_ROW_ID)
            .one(&self.db)
            .await?
        {
            return Ok(row);
        }
        let now = Utc::now();
        let am = security_setting::ActiveModel {
            id: Set(SETTINGS_ROW_ID),
            registration_mode: Set(MODE_ADMIN_ONLY.to_owned()),
            invite_ttl_hours: Set(DEFAULT_INVITE_TTL_HOURS),
            alert_tg_enabled: Set(false),
            alert_tg_chat_id: Set(None),
            alert_tg_api_base: Set(None),
            alert_webhook_enabled: Set(false),
            alert_webhook_url: Set(None),
            alert_smtp_enabled: Set(false),
            alert_smtp_host: Set(None),
            alert_smtp_port: Set(587),
            alert_smtp_from: Set(None),
            alert_smtp_to: Set(None),
            updated_at: Set(now),
        };
        match am.insert(&self.db).await {
            Ok(row) => Ok(row),
            Err(_) => match security_setting::Entity::find_by_id(SETTINGS_ROW_ID)
                .one(&self.db)
                .await?
            {
                Some(row) => Ok(row),
                None => Err(ApiError::internal("security settings unavailable")),
            },
        }
    }
    /// Persist ONLY patched columns (+ `updated_at`) so disjoint concurrent PUTs merge.
    async fn persist_patch(
        tx: &DatabaseTransaction,
        s: &SecuritySettings,
        patch: &SecuritySettingsPatch,
    ) -> Result<(), ApiError> {
        let mut upd = security_setting::Entity::update_many();
        if patch.registration_mode.is_some() {
            upd = upd.col_expr(
                security_setting::Column::RegistrationMode,
                Expr::val(s.registration_mode.as_str().to_owned()),
            );
        }
        if patch.invite_ttl_hours.is_some() {
            upd = upd.col_expr(
                security_setting::Column::InviteTtlHours,
                Expr::val(s.invite_ttl_hours),
            );
        }
        if patch.alert_tg_enabled.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertTgEnabled,
                Expr::val(s.alert_tg_enabled),
            );
        }
        if patch.alert_tg_chat_id.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertTgChatId,
                Expr::val(s.alert_tg_chat_id.clone()),
            );
        }
        if patch.alert_tg_api_base.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertTgApiBase,
                Expr::val(s.alert_tg_api_base.clone()),
            );
        }
        if patch.alert_webhook_enabled.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertWebhookEnabled,
                Expr::val(s.alert_webhook_enabled),
            );
        }
        if patch.alert_webhook_url.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertWebhookUrl,
                Expr::val(s.alert_webhook_url.clone()),
            );
        }
        if patch.alert_smtp_enabled.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertSmtpEnabled,
                Expr::val(s.alert_smtp_enabled),
            );
        }
        if patch.alert_smtp_host.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertSmtpHost,
                Expr::val(s.alert_smtp_host.clone()),
            );
        }
        if patch.alert_smtp_port.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertSmtpPort,
                Expr::val(s.alert_smtp_port),
            );
        }
        if patch.alert_smtp_from.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertSmtpFrom,
                Expr::val(s.alert_smtp_from.clone()),
            );
        }
        if patch.alert_smtp_to.is_some() {
            upd = upd.col_expr(
                security_setting::Column::AlertSmtpTo,
                Expr::val(s.alert_smtp_to.clone()),
            );
        }
        upd.col_expr(security_setting::Column::UpdatedAt, Expr::val(Utc::now()))
            .filter(security_setting::Column::Id.eq(SETTINGS_ROW_ID))
            .exec(tx)
            .await?;
        Ok(())
    }
}

fn row_to_settings(row: &security_setting::Model) -> SecuritySettings {
    SecuritySettings {
        registration_mode: RegistrationMode::parse(&row.registration_mode)
            .unwrap_or(RegistrationMode::AdminOnly),
        invite_ttl_hours: row.invite_ttl_hours,
        alert_tg_enabled: row.alert_tg_enabled,
        alert_tg_chat_id: row.alert_tg_chat_id.clone(),
        alert_tg_api_base: row.alert_tg_api_base.clone(),
        alert_webhook_enabled: row.alert_webhook_enabled,
        alert_webhook_url: row.alert_webhook_url.clone(),
        alert_smtp_enabled: row.alert_smtp_enabled,
        alert_smtp_host: row.alert_smtp_host.clone(),
        alert_smtp_port: row.alert_smtp_port,
        alert_smtp_from: row.alert_smtp_from.clone(),
        alert_smtp_to: row.alert_smtp_to.clone(),
    }
}
