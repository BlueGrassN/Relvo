//! Operator alert dispatch: Telegram Bot + generic webhook over
//! reqwest and TLS SMTP submission over lettre.
//!
//! Events arrive as plain [`AlertEvent`]s (or mapped from landed
//! [`PanelEvent`] types via [`alert_event_from_panel`]); this
//! module is deliberately `event_bus`-agnostic so the binary can
//! subscribe once and hand matching events here.
//!
//! Subscribe map — landed `PanelEvent.event_type` values treated
//! as alerts ([`ALERT_EVENT_TYPES`]): `quota_alert` /
//! `quota_exceeded` (billing), `node_quota_alert` /
//! `node_quota_no_new` / `node_quota_fused` (lifecycle sweep),
//! `route_reactivated` (lifecycle reactivation). `route.changed`
//! is informational and is **not** alerted.
//!
//! HTTP delivery guarantees: bounded timeout ([`ALERT_TIMEOUT_SECS`]),
//! redirects and proxies disabled, at most [`ALERT_MAX_ATTEMPTS`]
//! tries with short backoff on network/429/5xx only, response
//! bodies read with a hard cap, and URLs/tokens/secrets never
//! logged (the event type and channel name only).
//!
//! SMTP uses a single deadline from DNS through relay acceptance.
//! Never retry an ambiguous submission. The relay may already have
//! accepted the message when its response was lost.

mod smtp;

use std::fmt;
use std::time::Duration;

use relvo_crypto::Zeroizing;
use serde::Serialize;
use serde_json::Value;

use super::notify_config::{ALERT_MAX_ATTEMPTS, ALERT_TIMEOUT_SECS, AlertConfig};
use crate::error::ApiError;
use crate::traits::PanelEvent;

/// Landed panel event types that warrant an operator alert.
pub const ALERT_EVENT_TYPES: &[&str] = &[
    "quota_alert",
    "quota_exceeded",
    "node_quota_alert",
    "node_quota_no_new",
    "node_quota_fused",
    "route_reactivated",
];

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_MESSAGE_CHARS: usize = 2000;

/// One operator alert, channel-agnostic.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertEvent {
    pub event_type: String,
    pub title: String,
    pub message: String,
    pub occurred_at_unix: i64,
}

/// Map a landed [`PanelEvent`] to an alert, if its type is in
/// [`ALERT_EVENT_TYPES`]. The payload is rendered compactly and
/// truncated; panel payloads carry ids/counters, never secrets.
#[must_use]
pub fn alert_event_from_panel(event: &PanelEvent) -> Option<AlertEvent> {
    if !ALERT_EVENT_TYPES.contains(&event.event_type.as_str()) {
        return None;
    }
    let detail = serde_json::to_string(&event.payload).unwrap_or_default();
    let detail: String = detail.chars().take(MAX_MESSAGE_CHARS).collect();
    Some(AlertEvent {
        event_type: event.event_type.clone(),
        title: format!("Relvo alert: {}", event.event_type),
        message: format!("{}\n{}", event.event_type, detail),
        occurred_at_unix: event.occurred_at_unix,
    })
}

/// Each enabled channel counts as attempted even if its configuration
/// fails before network I/O. Errors omit URLs, tokens and message bodies.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct NotifyReport {
    pub telegram_attempted: bool,
    pub webhook_attempted: bool,
    pub smtp_attempted: bool,
    pub errors: Vec<String>,
}

impl NotifyReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.errors.is_empty()
    }
}

pub struct Notifier {
    config: AlertConfig,
    client: reqwest::Client,
}

impl fmt::Debug for Notifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notifier")
            .field("config", &self.config)
            .field("client", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct WebhookPayload<'a> {
    event_type: &'a str,
    title: &'a str,
    message: &'a str,
    occurred_at_unix: i64,
}
impl Notifier {
    /// Production client: bounded timeout, no redirects, no proxy
    /// (env proxies must not reroute trusted alert traffic).
    /// A mixed configuration is checked per channel by the send methods.
    /// Use [`AlertConfig::validate`] for a strict preflight of all settings.
    ///
    /// The workspace reqwest uses `rustls-no-provider`: the host
    /// binary must have installed a rustls crypto provider before
    /// calling this (the panel binary installs ring in `main`).
    pub fn new(config: AlertConfig) -> Result<Self, ApiError> {
        config.validate_for_dispatch()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(ALERT_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| ApiError::internal("alert client build failed"))?;
        Ok(Self { config, client })
    }

    /// Test seam: caller-built client (loopback fake servers).
    /// The config is still validated under the production rules
    /// unless `allow_loopback_http` was explicitly set.
    pub fn with_client(config: AlertConfig, client: reqwest::Client) -> Result<Self, ApiError> {
        config.validate_for_dispatch()?;
        Ok(Self { config, client })
    }

    #[must_use]
    pub fn config(&self) -> &AlertConfig {
        &self.config
    }

    /// Dispatch to every enabled channel. One channel's failure
    /// never prevents the others; failures are collected in the
    /// report (generic strings) rather than failing the caller.
    pub async fn dispatch(&self, event: &AlertEvent) -> NotifyReport {
        let mut report = NotifyReport::default();
        if self.config.tg_enabled {
            report.telegram_attempted = true;
            if let Err(e) = self.send_telegram(event).await {
                report.errors.push(format!("telegram: {e}"));
            }
        }
        if self.config.webhook_enabled {
            report.webhook_attempted = true;
            if let Err(e) = self.send_webhook(event).await {
                report.errors.push(format!("webhook: {e}"));
            }
        }
        if self.config.smtp_enabled {
            report.smtp_attempted = true;
            if let Err(e) = self.send_smtp(event).await {
                report.errors.push(format!("smtp: {}", e.message));
            }
        }
        report
    }

    /// Telegram `sendMessage`. The bot token travels only in the
    /// request path; it is never logged or included in errors.
    pub async fn send_telegram(&self, event: &AlertEvent) -> Result<(), ApiError> {
        let (token, chat_id) = self.config.telegram_route()?;
        let base = self.config.tg_api_base.trim_end_matches('/');
        let url = Zeroizing::new(format!("{base}/bot{token}/sendMessage"));
        let text: String = format!("{}\n{}", event.title, event.message)
            .chars()
            .take(MAX_MESSAGE_CHARS)
            .collect();
        let body = serde_json::json!({ "chat_id": chat_id, "text": text });
        self.post_json(&url, body, None).await
    }

    /// Generic webhook: JSON payload plus, when a secret is
    /// configured, an `Authorization: Bearer …` header. Redirects
    /// are disabled on the client, so a 3xx is a failure, not a hop.
    pub async fn send_webhook(&self, event: &AlertEvent) -> Result<(), ApiError> {
        let url = self.config.webhook_endpoint()?;
        let body = serde_json::to_value(WebhookPayload {
            event_type: &event.event_type,
            title: &event.title,
            message: &event.message,
            occurred_at_unix: event.occurred_at_unix,
        })
        .map_err(|_| ApiError::internal("alert payload serialization failed"))?;
        let secret = self
            .config
            .webhook_secret
            .as_ref()
            .filter(|secret| !secret.is_empty())
            .map(|secret| secret.as_str());
        self.post_json(url, body, secret).await
    }

    /// Submit to a TLS relay authorized to accept mail from this host.
    pub async fn send_smtp(&self, event: &AlertEvent) -> Result<(), ApiError> {
        smtp::send(self.config.smtp_relay()?, event).await
    }

    async fn post_json(
        &self,
        url: &str,
        body: Value,
        bearer: Option<&str>,
    ) -> Result<(), ApiError> {
        let last_err = ApiError::internal("alert delivery failed");
        for attempt in 0..ALERT_MAX_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(200 * (1 << (attempt - 1)))).await;
            }
            let mut req = self.client.post(url).json(&body);
            if let Some(secret) = bearer {
                req = req.bearer_auth(secret);
            }
            let sent = req.send().await;
            if let Ok(resp) = sent {
                let status = resp.status();
                // Bounded drain; body content is never logged.
                let _ = read_bounded(resp).await;
                if status.is_success() {
                    return Ok(());
                }
                let retryable =
                    status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
                if !retryable || attempt + 1 >= ALERT_MAX_ATTEMPTS {
                    return Err(last_err);
                }
            } else if attempt + 1 >= ALERT_MAX_ATTEMPTS {
                return Err(last_err);
            }
        }
        Err(last_err)
    }
}

async fn read_bounded(resp: reqwest::Response) -> usize {
    use futures_util::StreamExt as _;
    let mut total: usize = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => {
                total += bytes.len();
                if total > MAX_RESPONSE_BYTES {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    total
}
