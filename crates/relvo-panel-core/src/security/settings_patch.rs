//! Settings patch payload and cross-field validation.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::settings::{RegistrationMode, SecuritySettings};
use crate::error::ApiError;
use crate::error::ErrorCode;

/// Patch payload for settings updates (all fields optional).
/// Unknown fields are rejected (`deny_unknown_fields`) so a stray
/// `alert_tg_bot_token` key can never be silently accepted here —
/// secrets are runtime-injected, never stored.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecuritySettingsPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_mode: Option<RegistrationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_ttl_hours: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_tg_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_tg_chat_id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_tg_api_base: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_webhook_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_webhook_url: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_host: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_port: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_from: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_smtp_to: Option<Option<String>>,
}

/// Trim-and-drop-empty helper for optional stored strings.
pub(crate) fn clean(v: Option<&String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

pub(crate) fn validation(msg: &str) -> ApiError {
    ApiError::new(ErrorCode::ValidationFailed, msg.to_owned())
}

/// Cross-field validation for the *stored* (non-secret) config.
/// Secret presence is validated at dispatch time by the notifier,
/// since secrets never live in this row.
pub fn validate_settings(s: &SecuritySettings) -> Result<(), ApiError> {
    if s.alert_tg_enabled && s.alert_tg_chat_id.as_deref().is_none_or(str::is_empty) {
        return Err(validation(
            "alert_tg_chat_id required when telegram alerts enabled",
        ));
    }
    if let Some(base) = &s.alert_tg_api_base {
        super::notify_config::validate_https_url(base, false)?;
    }
    if s.alert_webhook_enabled && s.alert_webhook_url.as_deref().is_none_or(str::is_empty) {
        return Err(validation(
            "alert_webhook_url required when webhook alerts enabled",
        ));
    }
    if let Some(url) = &s.alert_webhook_url {
        super::notify_config::validate_https_url(url, false)?;
    }
    if s.alert_smtp_enabled {
        super::notify_config::SmtpConfig::from_settings(s)
            .ok_or_else(|| validation("smtp routing incomplete"))?
            .relay()?;
    }
    Ok(())
}

/// Apply `patch` onto `current` (range checks + string cleaning),
/// then run cross-field validation. Pure — no I/O.
pub(crate) fn apply_patch(
    current: &SecuritySettings,
    patch: &SecuritySettingsPatch,
) -> Result<SecuritySettings, ApiError> {
    use super::settings::{MAX_INVITE_TTL_HOURS, MIN_INVITE_TTL_HOURS};
    let mut next = current.clone();
    if let Some(m) = patch.registration_mode {
        next.registration_mode = m;
    }
    if let Some(v) = patch.invite_ttl_hours {
        if !(MIN_INVITE_TTL_HOURS..=MAX_INVITE_TTL_HOURS).contains(&v) {
            return Err(validation("invite_ttl_hours out of range"));
        }
        next.invite_ttl_hours = v;
    }
    if let Some(v) = patch.alert_tg_enabled {
        next.alert_tg_enabled = v;
    }
    if let Some(v) = &patch.alert_tg_chat_id {
        next.alert_tg_chat_id = clean(v.as_ref());
    }
    if let Some(v) = &patch.alert_tg_api_base {
        next.alert_tg_api_base = clean(v.as_ref());
    }
    if let Some(v) = patch.alert_webhook_enabled {
        next.alert_webhook_enabled = v;
    }
    if let Some(v) = &patch.alert_webhook_url {
        next.alert_webhook_url = clean(v.as_ref());
    }
    if let Some(v) = patch.alert_smtp_enabled {
        next.alert_smtp_enabled = v;
    }
    if let Some(v) = &patch.alert_smtp_host {
        next.alert_smtp_host = clean(v.as_ref());
    }
    if let Some(v) = patch.alert_smtp_port {
        if !(1..=65535).contains(&v) {
            return Err(validation("alert_smtp_port out of range"));
        }
        next.alert_smtp_port = v;
    }
    if let Some(v) = &patch.alert_smtp_from {
        next.alert_smtp_from = clean(v.as_ref());
    }
    if let Some(v) = &patch.alert_smtp_to {
        next.alert_smtp_to = clean(v.as_ref());
    }
    validate_settings(&next)?;
    Ok(next)
}
