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
//! `route_reactivated` and `routes_expired` (lifecycle), plus
//! scheduled backup failures, node disconnects and failed route reports.
//! Successful route reports and `route.changed` are informational.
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

pub mod outbox;
mod resolver;
mod smtp;

use std::fmt;
use std::time::Duration;

use relvo_crypto::Zeroizing;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::notify_config::{ALERT_MAX_ATTEMPTS, ALERT_TIMEOUT_SECS, AlertConfig};
use crate::backup::scheduler::status::{FAILURE_EVENT, Failure};
use crate::error::ApiError;
use crate::traits::PanelEvent;

/// Landed panel event types that warrant an operator alert.
pub const ALERT_EVENT_TYPES: &[&str] = &[
    FAILURE_EVENT,
    "node_offline",
    "node_expired",
    "quota_grant_expired",
    "workspace_quota_alert",
    "routes_expired",
    "route.status",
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub event_type: String,
    pub title: String,
    pub message: String,
    pub occurred_at_unix: i64,
}

/// Map a landed [`PanelEvent`] to an alert, if its type is in
/// [`ALERT_EVENT_TYPES`]. Project the fields for each event before
/// rendering so newly added internal fields cannot leak into a channel.
#[must_use]
pub fn alert_event_from_panel(event: &PanelEvent) -> Option<AlertEvent> {
    if !ALERT_EVENT_TYPES.contains(&event.event_type.as_str()) {
        return None;
    }
    let id = |key: &str| uuid::Uuid::parse_str(event.payload.get(key)?.as_str()?).ok();
    let detail = match event.event_type.as_str() {
        FAILURE_EVENT => {
            let failure: Failure = serde_json::from_value(event.payload.clone()).ok()?;
            serde_json::to_string(&failure).ok()?
        }
        "node_offline" => format!("node_id={}", id("node_id")?),
        "node_expired" => format!(
            "node_id={} expires_at={}",
            id("node_id")?,
            event.payload["deadline_unix"].as_i64()?
        ),
        "quota_grant_expired" => format!(
            "workspace_id={} grant_id={} expires_at={}",
            id("workspace_id")?,
            id("grant_id")?,
            event.payload["deadline_unix"].as_i64()?
        ),
        "workspace_quota_alert" => format!(
            "workspace_id={} usage={}%",
            id("workspace_id")?,
            event.payload["percent"]
                .as_u64()
                .filter(|n| matches!(*n, 80 | 100))?
        ),
        "routes_expired" => format!(
            "count={}",
            event.payload["count"].as_u64().filter(|n| *n > 0)?
        ),
        "route.status" => {
            // Never forward agent-supplied errors, port numbers or addresses.
            let state = i32::try_from(event.payload["sync_state"].as_i64()?).ok()?;
            if relvo_proto::v1::SyncState::try_from(state).ok()?
                != relvo_proto::v1::SyncState::Failed
            {
                return None;
            }
            format!(
                "failed node_id={} route_id={} version={}",
                id("node_id")?,
                id("route_id")?,
                event.payload["version"].as_u64()?
            )
        }
        "route_reactivated" => format!("route_id={}", id("route_id")?),
        "quota_alert" | "quota_exceeded" => {
            let quota: RouteQuota = serde_json::from_value(event.payload.clone()).ok()?;
            serde_json::to_string(&quota).ok()?
        }
        "node_quota_alert" | "node_quota_no_new" | "node_quota_fused" => {
            let quota: NodeQuota = serde_json::from_value(event.payload.clone()).ok()?;
            // The ledger can exceed u64 and emits this counter as decimal text.
            quota.counted_quota_bytes.parse::<u128>().ok()?;
            serde_json::to_string(&quota).ok()?
        }
        _ => return None,
    };
    let detail: String = detail.chars().take(MAX_MESSAGE_CHARS).collect();
    Some(AlertEvent {
        event_type: event.event_type.clone(),
        title: format!("Relvo alert: {}", event.event_type),
        message: format!("{}\n{}", event.event_type, detail),
        occurred_at_unix: event.occurred_at_unix,
    })
}

#[derive(Serialize, Deserialize)]
struct RouteQuota {
    route_id: uuid::Uuid,
    traffic_used_bytes: u64,
    traffic_limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    traffic_alert_pct: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cutoff_mode: Option<crate::dto::CutoffMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_exhausted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overrun_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct NodeQuota {
    node_id: uuid::Uuid,
    action: crate::dto::OverLimitAction,
    counted_quota_bytes: String,
    monthly_traffic_limit_bytes: u64,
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

/// Channels that accepted a notification. The caller controls how long a
/// delivery is remembered and resets it when a destination changes.
#[derive(Default)]
pub struct DeliveredChannels {
    pub telegram: bool,
    pub webhook: bool,
    pub smtp: bool,
}

#[derive(Clone, Copy)]
enum Acknowledgement {
    Http,
    Telegram,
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
            .dns_resolver(std::sync::Arc::new(resolver::AlertResolver))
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
        self.dispatch_pending(event, &mut DeliveredChannels::default())
            .await
    }

    /// Retry only the channels that have not yet accepted this alert.
    pub async fn dispatch_pending(
        &self,
        event: &AlertEvent,
        delivered: &mut DeliveredChannels,
    ) -> NotifyReport {
        let mut report = NotifyReport::default();
        if self.config.tg_enabled && !delivered.telegram {
            report.telegram_attempted = true;
            if let Err(e) = self.send_telegram(event).await {
                report.errors.push(format!("telegram: {e}"));
            } else {
                delivered.telegram = true;
            }
        }
        if self.config.webhook_enabled && !delivered.webhook {
            report.webhook_attempted = true;
            if let Err(e) = self.send_webhook(event).await {
                report.errors.push(format!("webhook: {e}"));
            } else {
                delivered.webhook = true;
            }
        }
        if self.config.smtp_enabled && !delivered.smtp {
            report.smtp_attempted = true;
            if let Err(e) = self.send_smtp(event).await {
                report.errors.push(format!("smtp: {}", e.message));
            } else {
                delivered.smtp = true;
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
        self.post_json(&url, body, None, Acknowledgement::Telegram, None)
            .await
    }

    /// Generic webhook: JSON payload plus, when a secret is
    /// configured, an `Authorization: Bearer …` header. Redirects
    /// are disabled on the client, so a 3xx is a failure, not a hop.
    pub async fn send_webhook(&self, event: &AlertEvent) -> Result<(), ApiError> {
        self.send_webhook_with_id(event, None).await
    }

    /// Durable deliveries carry a stable HTTP idempotency key. A receiver
    /// can use it to suppress repeats after ambiguous network failures.
    pub async fn send_webhook_with_id(
        &self,
        event: &AlertEvent,
        event_id: Option<uuid::Uuid>,
    ) -> Result<(), ApiError> {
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
        self.post_json(url, body, secret, Acknowledgement::Http, event_id)
            .await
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
        expected: Acknowledgement,
        event_id: Option<uuid::Uuid>,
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
            if let Some(id) = event_id {
                req = req.header("Idempotency-Key", id.to_string());
            }
            let sent = req.send().await;
            if let Ok(resp) = sent {
                let status = resp.status();
                if accepted(resp, expected).await {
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

#[derive(Deserialize)]
struct TelegramAck {
    ok: bool,
}

// Only a successful Telegram response needs a JSON acknowledgement. Generic
// webhooks accept any 2xx, even when the bounded drain cannot finish.
async fn accepted(resp: reqwest::Response, expected: Acknowledgement) -> bool {
    let success = resp.status().is_success();
    let telegram = success && matches!(expected, Acknowledgement::Telegram);
    let body = read_bounded(resp, telegram).await;
    if !telegram {
        return success;
    }
    body.is_some_and(|bytes| {
        // Serde can also decode a struct from a sequence. Only objects qualify.
        bytes.trim_ascii_start().starts_with(b"{")
            && serde_json::from_slice::<TelegramAck>(&bytes).is_ok_and(|ack| ack.ok)
    })
}

async fn read_bounded(resp: reqwest::Response, collect: bool) -> Option<Vec<u8>> {
    use futures_util::StreamExt as _;
    let mut remaining = MAX_RESPONSE_BYTES;
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.ok()?;
        remaining = remaining.checked_sub(bytes.len())?;
        if collect {
            body.extend_from_slice(&bytes);
        }
    }
    Some(body)
}

#[cfg(test)]
mod acknowledgement_tests {
    use super::{
        Acknowledgement::{Http, Telegram},
        MAX_RESPONSE_BYTES, accepted,
    };

    fn response(status: u16, body: &[u8]) -> reqwest::Response {
        http::Response::builder()
            .status(status)
            .body(body.to_vec())
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn telegram_requires_an_explicit_success() {
        let ok = br#"{"ok":true,"result":{"message_id":7}}"#;
        assert!(accepted(response(200, ok), Telegram).await);
        assert!(!accepted(response(503, ok), Telegram).await);
        for body in [
            r#"{"ok":false}"#,
            r#"{"ok":"true"}"#,
            r#"{"ok":false,"ok":true}"#,
            "[true]",
            r#"{"result":{"ok":true}}"#,
            "{}",
            "null",
            "",
            r#"{"ok":true"#,
        ] {
            assert!(!accepted(response(200, body.as_bytes()), Telegram).await);
        }
    }

    #[tokio::test]
    async fn bounded_body_and_webhook_status_are_independent() {
        let mut padded = br#"{"ok":true}"#.to_vec();
        padded.resize(MAX_RESPONSE_BYTES, b' ');
        assert!(accepted(response(200, &padded), Telegram).await);
        padded.push(b' ');
        assert!(!accepted(response(200, &padded), Telegram).await);
        assert!(accepted(response(200, &padded), Http).await);
        assert!(accepted(response(200, br#"{"ok":false}"#), Http).await);
        assert!(accepted(response(204, b""), Http).await);
        assert!(!accepted(response(503, b""), Http).await);
    }
}
