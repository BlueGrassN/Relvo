//! Alert delivery configuration + URL trust boundary.
//!
//! ## Trust boundary (read before wiring)
//!
//! Alert webhook / Telegram endpoints are **operator-configured**
//! trusted targets: only an authenticated security admin (or the
//! binary's config file) can set them, so they are treated as
//! trusted input rather than attacker input. Even so, a stored URL
//! must not become an SSRF footgun for a *future* less-trusted
//! writer, therefore:
//!
//! - `https` only (loopback `http` only when the explicit
//!   `allow_loopback_http` test/binary seam is set);
//! - literal private / loopback / link-local / cloud-metadata IPs
//!   are refused (v4, v6, and v4-mapped-v6 forms), as are the
//!   `metadata.google.internal` / `metadata` hostnames;
//! - credentials-in-URL and fragments are refused;
//! - the reqwest client built by [`super::notify`] disables
//!   redirects and proxies, so a 3xx cannot bounce the request to
//!   an internal target.
//!
//! Residual HTTP risk: a public hostname that *resolves* to a private
//! address (DNS rebinding) is not re-validated after resolution.
//! That is accepted for operator-trusted destinations and is why
//! the writer side stays admin-only; pinning resolved addresses is
//! future hardening, not done here.
//!
//! SMTP requires a TLS relay. Check DNS answers before dialing and
//! authenticate the original relay host. The HTTP loopback exception
//! never applies to SMTP.
//!
//! Secrets (Telegram bot token and webhook secret) live only in memory as
//! [`Zeroizing`] values, are injected by the binary from its
//! operator config/env, and are redacted in `Debug`. They are
//! **never** persisted in `security_setting` (non-secret routing
//! flags only) and never logged.

use std::fmt;
use std::net::IpAddr;

use lettre::Address;
use relvo_core::dns::{normalize_target_host as canonical_host, valid_target_host};
use relvo_core::guard::validate_resolved_endpoint;
use relvo_crypto::Zeroizing;

use super::settings::SecuritySettings;
use crate::error::{ApiError, ErrorCode};

pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";
/// Per-attempt HTTP timeout and cumulative SMTP delivery deadline.
pub const ALERT_TIMEOUT_SECS: u64 = 5;
/// Hard retry budget (total attempts, initial try included).
pub const ALERT_MAX_ATTEMPTS: u32 = 3;

fn validation(msg: &str) -> ApiError {
    ApiError::new(ErrorCode::ValidationFailed, msg.to_owned())
}

pub(super) fn ssrf_blocked() -> ApiError {
    ApiError::new(ErrorCode::SsrfBlocked, "Alert destination is not allowed")
}

/// One sender and recipient on an operator-authorized SMTP relay.
/// Port 465 uses implicit TLS. Other ports require STARTTLS.
/// Relay authorization is by source network. No SMTP credentials are stored.
#[derive(Debug, Clone, PartialEq)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub from: String,
    pub to: String,
}

pub(super) struct Relay {
    pub host: String,
    pub port: u16,
    pub from: Address,
    pub to: Address,
}

impl SmtpConfig {
    pub(super) fn from_settings(s: &SecuritySettings) -> Option<Self> {
        Some(Self {
            host: s.alert_smtp_host.clone()?,
            // An out-of-range legacy setting must fail validation, never
            // redirect the alert to a different default port.
            port: u16::try_from(s.alert_smtp_port).unwrap_or(0),
            from: s.alert_smtp_from.clone()?,
            to: s.alert_smtp_to.clone()?,
        })
    }

    pub(super) fn relay(&self) -> Result<Relay, ApiError> {
        if self.port == 0 || self.host.len() > 254 || !valid_target_host(&self.host) {
            return Err(validation("valid smtp host/port required"));
        }
        let host = canonical_host(&self.host);
        if self.port == 25
            || is_loopback_host(&host)
            || matches!(host.as_str(), "metadata" | "metadata.google.internal")
        {
            return Err(ssrf_blocked());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            validate_resolved_endpoint((ip, self.port).into(), false)
                .map_err(|_| ssrf_blocked())?;
        }
        Ok(Relay {
            host,
            port: self.port,
            from: mailbox(&self.from)?,
            to: mailbox(&self.to)?,
        })
    }
}

fn mailbox(raw: &str) -> Result<Address, ApiError> {
    let invalid = || validation("valid smtp from/to address required");
    if raw.len() > 254 || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid());
    }
    raw.parse::<Address>().map_err(|_| invalid())
}

/// Runtime alert configuration. Build from the DB
/// [`super::settings::SecuritySettings`] (routing) plus secrets
/// injected by the binary; see [`AlertConfig::from_settings`].
#[allow(
    clippy::struct_excessive_bools,
    reason = "one enable flag per independent channel"
)]
#[derive(Clone, PartialEq)]
pub struct AlertConfig {
    pub tg_enabled: bool,
    pub tg_chat_id: Option<String>,
    pub tg_bot_token: Option<Zeroizing<String>>,
    pub tg_api_base: String,
    pub webhook_enabled: bool,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<Zeroizing<String>>,
    pub smtp_enabled: bool,
    pub smtp: Option<SmtpConfig>,
    /// Test/binary seam: permit plain-http loopback destinations
    /// (fake alert servers on `127.0.0.1:0`). Production binary
    /// wiring must leave this `false`.
    pub allow_loopback_http: bool,
}

impl fmt::Debug for AlertConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertConfig")
            .field("tg_enabled", &self.tg_enabled)
            .field("tg_chat_id", &"[REDACTED]")
            .field("tg_bot_token", &"[REDACTED]")
            .field("tg_api_base", &"[REDACTED]")
            .field("webhook_enabled", &self.webhook_enabled)
            .field("webhook_url", &"[REDACTED]")
            .field("webhook_secret", &"[REDACTED]")
            .field("smtp_enabled", &self.smtp_enabled)
            .field("smtp", &"[REDACTED]")
            .field("allow_loopback_http", &self.allow_loopback_http)
            .finish()
    }
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            tg_enabled: false,
            tg_chat_id: None,
            tg_bot_token: None,
            tg_api_base: DEFAULT_TELEGRAM_API_BASE.to_owned(),
            webhook_enabled: false,
            webhook_url: None,
            webhook_secret: None,
            smtp_enabled: false,
            smtp: None,
            allow_loopback_http: false,
        }
    }
}

impl AlertConfig {
    /// Merge persisted routing settings with runtime-injected secrets.
    #[must_use]
    pub fn from_settings(
        s: &SecuritySettings,
        tg_bot_token: Option<Zeroizing<String>>,
        webhook_secret: Option<Zeroizing<String>>,
    ) -> Self {
        Self {
            tg_enabled: s.alert_tg_enabled,
            tg_chat_id: s.alert_tg_chat_id.clone(),
            tg_bot_token,
            tg_api_base: s
                .alert_tg_api_base
                .clone()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_TELEGRAM_API_BASE.to_owned()),
            webhook_enabled: s.alert_webhook_enabled,
            webhook_url: s.alert_webhook_url.clone(),
            webhook_secret,
            smtp_enabled: s.alert_smtp_enabled,
            smtp: if s.alert_smtp_enabled {
                SmtpConfig::from_settings(s)
            } else {
                None
            },
            allow_loopback_http: false,
        }
    }

    pub(super) fn smtp_relay(&self) -> Result<Relay, ApiError> {
        if !self.smtp_enabled {
            return Err(validation("smtp alerts disabled"));
        }
        self.smtp
            .as_ref()
            .ok_or_else(|| validation("smtp routing incomplete"))?
            .relay()
    }

    pub(super) fn telegram_route(&self) -> Result<(&str, &str), ApiError> {
        if !self.tg_enabled {
            return Err(validation("telegram alerts disabled"));
        }
        let token = self
            .tg_bot_token
            .as_ref()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| validation("telegram bot token required"))?;
        let chat = self
            .tg_chat_id
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| validation("telegram chat id required"))?;
        validate_alert_url(&self.tg_api_base, self.allow_loopback_http)?;
        Ok((token.as_str(), chat))
    }

    pub(super) fn webhook_endpoint(&self) -> Result<&str, ApiError> {
        if !self.webhook_enabled {
            return Err(validation("webhook alerts disabled"));
        }
        let url = self
            .webhook_url
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| validation("webhook url required"))?;
        validate_alert_url(url, self.allow_loopback_http)?;
        Ok(url)
    }

    /// Strict preflight checks all enabled channels without resolving names.
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.tg_enabled {
            self.telegram_route()?;
        }
        if self.webhook_enabled {
            self.webhook_endpoint()?;
        }
        if self.smtp_enabled {
            self.smtp_relay()?;
        }
        Ok(())
    }

    /// Keep early errors for standalone notifiers. When multiple channels
    /// are enabled, each send validates its own settings before any I/O so
    /// dispatch can report every error and still deliver on valid channels.
    pub(super) fn validate_for_dispatch(&self) -> Result<(), ApiError> {
        let enabled = [self.tg_enabled, self.webhook_enabled, self.smtp_enabled];
        if enabled.into_iter().filter(|on| *on).count() <= 1 {
            self.validate()?;
        }
        Ok(())
    }
}

/// True for literal IPs that must never be alert destinations in
/// production: loopback, private, link-local (incl. cloud metadata
/// `169.254.169.254` and IPv6 `fe80::/10`), unspecified, and the
/// IPv6 unique-local / documentation ranges reqwest would dial.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || ((v6.segments()[0] & 0xff00) == 0x0100 && v6.segments()[1] == 0xdb8)
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let canon = canonical_host(host);
    canon == "localhost"
        || canon.ends_with(".localhost")
        || canon.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn host_of(url: &reqwest::Url) -> &str {
    url.host_str().unwrap_or_default()
}

/// Validate a stored alert URL under the trust boundary above.
/// `allow_loopback_http` additionally permits `http://127.0.0.1…`
/// test servers (and still refuses every other blocked literal).
pub fn validate_alert_url(raw: &str, allow_loopback_http: bool) -> Result<(), ApiError> {
    validate_https_url(raw, allow_loopback_http)
}

/// Settings-layer validation: https (or loopback-http seam) and no
/// blocked literal/metadata host. Shared with `settings`.
pub fn validate_https_url(raw: &str, allow_loopback_http: bool) -> Result<(), ApiError> {
    if raw.len() > 2048 || raw.chars().any(char::is_whitespace) {
        return Err(validation("invalid alert destination url"));
    }
    let url = reqwest::Url::parse(raw).map_err(|_| validation("invalid alert destination url"))?;
    if url.username() != "" || url.password().is_some() || url.fragment().is_some() {
        return Err(validation("invalid alert destination url"));
    }
    let host = host_of(&url);
    if host.is_empty() {
        return Err(validation("invalid alert destination url"));
    }
    let canon = canonical_host(host);
    if matches!(canon.as_str(), "metadata" | "metadata.google.internal") {
        return Err(ssrf_blocked());
    }
    let loopback = is_loopback_host(host);
    let https = url.scheme() == "https";
    let http_loopback = allow_loopback_http && url.scheme() == "http" && loopback;
    if !https && !http_loopback {
        return Err(validation("alert destination must use https"));
    }
    if let Ok(ip) = canon.parse::<IpAddr>()
        && is_blocked_ip(ip)
        && !(allow_loopback_http && ip.is_loopback())
    {
        return Err(ssrf_blocked());
    }
    if loopback && !allow_loopback_http {
        return Err(ssrf_blocked());
    }
    Ok(())
}
