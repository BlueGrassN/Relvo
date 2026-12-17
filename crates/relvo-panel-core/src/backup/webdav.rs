//! `WebDAV` `PUT` backup pusher (Basic auth, HTTPS required
//! unless `allow_http` is set explicitly).

use super::{
    MAX_BUNDLE_BYTES, bad, ensure_push_success, http_client, internal, read_bounded_async,
    uri_encode_segment, validate_file_name,
};
use crate::error::ApiError;
use base64::{Engine, engine::general_purpose::STANDARD};
use relvo_crypto::Zeroizing;
use std::fmt;
use std::path::Path;
use std::time::Duration;

/// `WebDAV` sink configuration. Password is zeroizing + redacted.
pub struct WebdavConfig {
    pub base_url: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub allow_http: bool,
    pub timeout_secs: u64,
}
impl WebdavConfig {
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            username: username.into(),
            password: Zeroizing::new(password.into()),
            allow_http: false,
            timeout_secs: 120,
        }
    }
    fn parse_base(&self) -> Result<reqwest::Url, ApiError> {
        let url =
            reqwest::Url::parse(&self.base_url).map_err(|_| bad("invalid WebDAV base URL"))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(bad("WebDAV credentials must not be embedded in the URL"));
        }
        let ok = url.scheme() == "https" || (url.scheme() == "http" && self.allow_http);
        if !ok {
            return Err(bad("WebDAV base URL must use HTTPS"));
        }
        Ok(url)
    }
    fn object_url(&self, file_name: &str) -> Result<reqwest::Url, ApiError> {
        validate_file_name(file_name)?;
        self.parse_base()?;
        let joined = format!(
            "{}/{}",
            self.base_url.trim_end_matches('/'),
            uri_encode_segment(file_name)
        );
        reqwest::Url::parse(&joined).map_err(|_| bad("invalid WebDAV base URL"))
    }
}
impl fmt::Debug for WebdavConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebdavConfig")
            .field("base_url", &self.base_url)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("allow_http", &self.allow_http)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}
/// `Authorization: Basic …` value for `username:password`.
#[must_use]
pub fn basic_auth_value(username: &str, password: &str) -> String {
    let credential = Zeroizing::new(format!("{username}:{password}"));
    format!("Basic {}", STANDARD.encode(credential.as_str()))
}
/// Pure request construction (offline-testable): `PUT {base}/{file}`.
pub fn build_request(
    cfg: &WebdavConfig,
    file_name: &str,
    bytes: &[u8],
) -> Result<reqwest::Request, ApiError> {
    if cfg.username.contains(':') || cfg.username.chars().any(char::is_control) {
        return Err(bad("invalid WebDAV username"));
    }
    let url = cfg.object_url(file_name)?;
    let mut request = reqwest::Request::new(reqwest::Method::PUT, url);
    let auth =
        reqwest::header::HeaderValue::from_str(&basic_auth_value(&cfg.username, &cfg.password))
            .map_err(|_| internal("WebDAV request build failed"))?;
    request
        .headers_mut()
        .insert(reqwest::header::AUTHORIZATION, auth);
    request.headers_mut().insert(
        reqwest::header::CONTENT_TYPE,
        reqwest::header::HeaderValue::from_static("application/octet-stream"),
    );
    *request.timeout_mut() = Some(Duration::from_secs(cfg.timeout_secs.max(1)));
    *request.body_mut() = Some(bytes.to_vec().into());
    Ok(request)
}
/// Push in-memory backup bytes via `WebDAV`. The client is built
/// internally via [`http_client`] (redirects disabled).
pub async fn push_bytes(cfg: &WebdavConfig, file_name: &str, bytes: &[u8]) -> Result<(), ApiError> {
    let request = build_request(cfg, file_name, bytes)?;
    let response = http_client()?
        .execute(request)
        .await
        .map_err(|_| internal("WebDAV push failed"))?;
    ensure_push_success(response, "webdav").await
}
/// Push a backup file (bounded read at the `RVBK1` cap).
pub async fn push_file(cfg: &WebdavConfig, file_name: &str, path: &Path) -> Result<(), ApiError> {
    let bytes = read_bounded_async(path, MAX_BUNDLE_BYTES).await?;
    push_bytes(cfg, file_name, &bytes).await
}
