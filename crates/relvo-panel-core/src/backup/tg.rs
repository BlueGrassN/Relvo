//! Telegram Bot `sendDocument` backup pusher.
//!
//! This workspace builds `reqwest` without `multipart`, so the pusher
//! frames the body manually. Telegram caps Bot API documents at 50 MB,
//! below the 256 MiB `RVBK1` ceiling, so
//! oversized backups fail this sink loudly (other sinks and the
//! local file are unaffected).

use super::{
    MAX_BUNDLE_BYTES, bad, ensure_push_success, http_client, internal, read_bounded_async,
    validate_file_name,
};
use crate::error::ApiError;
use relvo_crypto::Zeroizing;
use std::fmt;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;

/// Document ceiling enforced here (50 MB Bot API cap minus framing).
pub const MAX_TELEGRAM_BYTES: usize = 49_000_000;
/// Default Bot API origin.
pub const DEFAULT_API_BASE: &str = "https://api.telegram.org";

/// Telegram sink configuration. Token is zeroizing + redacted.
pub struct TgConfig {
    pub bot_token: Zeroizing<String>,
    pub chat_id: String,
    pub api_base: String,
    pub timeout_secs: u64,
}
impl TgConfig {
    #[must_use]
    pub fn new(bot_token: impl Into<String>, chat_id: impl Into<String>) -> Self {
        Self {
            bot_token: Zeroizing::new(bot_token.into()),
            chat_id: chat_id.into(),
            api_base: DEFAULT_API_BASE.to_owned(),
            timeout_secs: 120,
        }
    }
    fn validate(&self) -> Result<(), ApiError> {
        if self.bot_token.trim().is_empty()
            || self
                .bot_token
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/')
        {
            return Err(bad("invalid Telegram bot token"));
        }
        if self.chat_id.is_empty() || self.chat_id.chars().any(char::is_control) {
            return Err(bad("invalid Telegram chat id"));
        }
        let url =
            reqwest::Url::parse(&self.api_base).map_err(|_| bad("invalid Telegram API base"))?;
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "::1" | "localhost"));
        if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
            return Err(bad("Telegram API base must use HTTPS"));
        }
        Ok(())
    }
}
impl fmt::Debug for TgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TgConfig")
            .field("bot_token", &"[REDACTED]")
            .field("chat_id", &self.chat_id)
            .field("api_base", &self.api_base)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}
/// Frame a `multipart/form-data` body (`chat_id` + `document`).
/// Pure: the only entropy is the boundary.
#[must_use]
pub fn build_multipart_body(chat_id: &str, file_name: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    let boundary = format!("----RelvoBackup{}", Uuid::new_v4().simple());
    let mut body = Vec::with_capacity(bytes.len() + 512);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat_id}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{file_name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}
/// Pure request construction (offline-testable): `POST
/// {api_base}/bot{token}/sendDocument`.
pub fn build_request(
    cfg: &TgConfig,
    file_name: &str,
    bytes: &[u8],
) -> Result<reqwest::Request, ApiError> {
    cfg.validate()?;
    validate_file_name(file_name)?;
    if file_name.contains('"') {
        return Err(bad("invalid backup file name"));
    }
    if bytes.len() > MAX_TELEGRAM_BYTES {
        return Err(bad("backup exceeds Telegram 50 MB limit"));
    }
    let (content_type, body) = build_multipart_body(&cfg.chat_id, file_name, bytes);
    let url = reqwest::Url::parse(&format!(
        "{}/bot{}/sendDocument",
        cfg.api_base.trim_end_matches('/'),
        cfg.bot_token.as_str()
    ))
    .map_err(|_| internal("Telegram request build failed"))?;
    let mut request = reqwest::Request::new(reqwest::Method::POST, url);
    let content_type = reqwest::header::HeaderValue::from_str(&content_type)
        .map_err(|_| internal("Telegram request build failed"))?;
    request
        .headers_mut()
        .insert(reqwest::header::CONTENT_TYPE, content_type);
    *request.timeout_mut() = Some(Duration::from_secs(cfg.timeout_secs.max(1)));
    *request.body_mut() = Some(body.into());
    Ok(request)
}
/// Push in-memory backup bytes to Telegram. The client is built
/// internally via [`http_client`] (redirects disabled) — callers
/// cannot substitute a redirect-following client for the
/// token-bearing request URL.
pub async fn push_bytes(cfg: &TgConfig, file_name: &str, bytes: &[u8]) -> Result<(), ApiError> {
    let request = build_request(cfg, file_name, bytes)?;
    let response = http_client()?
        .execute(request)
        .await
        .map_err(|_| internal("Telegram push failed"))?;
    ensure_push_success(response, "telegram").await
}
/// Push a backup file (bounded read at the `RVBK1` cap).
pub async fn push_file(cfg: &TgConfig, file_name: &str, path: &Path) -> Result<(), ApiError> {
    let bytes = read_bounded_async(path, MAX_BUNDLE_BYTES).await?;
    push_bytes(cfg, file_name, &bytes).await
}
