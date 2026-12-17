//! Package downloads use an injectable fetcher. The production
//! `reqwest` implementation checks each redirect manually.
//!
//! The production fetcher never follows redirects implicitly
//! (`redirect::Policy::none()`); each hop is resolved through
//! [`super::validate::resolve_redirect`] (same-origin + trusted) up
//! to [`super::validate::MAX_REDIRECTS`]. The panel token is attached
//! only after the origin check passes and is never logged. The body
//! is streamed with a hard cap at the declared `package_size_bytes`:
//! exceeding it aborts immediately.

use std::future::Future;
use std::pin::Pin;

use relvo_crypto::Zeroizing;

use super::validate::{MAX_REDIRECTS, resolve_redirect, validate_trusted_url};

/// Fetcher failures (no URLs/secrets in messages).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DownloadError {
    #[error("untrusted package origin")]
    UntrustedOrigin,
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("unexpected http status")]
    BadStatus,
    #[error("download exceeded declared package size")]
    TooLarge,
    #[error("download transport failed")]
    Transport,
}

/// Boxed fetch future (object-safe seam for tests/fakes).
pub type FetchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<u8>, DownloadError>> + Send + 'a>>;

/// Downloads the package bounded by `max_bytes` (the declared task
/// size). Object-safe via a boxed future (agent crate has no
/// `async-trait` edge).
pub trait PackageFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        panel_token: Option<Zeroizing<String>>,
        max_bytes: u64,
        trusted_origins: &'a [String],
    ) -> FetchFuture<'a>;
}

/// Production fetcher over reqwest (rustls, redirects disabled).
#[derive(Clone)]
pub struct ReqwestFetcher {
    client: reqwest::Client,
}

impl ReqwestFetcher {
    /// Production fetcher: redirects disabled (manual per-hop
    /// recheck in `fetch`), 300s timeout. Fails loudly on build
    /// error — there is intentionally NO fallback to a default
    /// redirect-following client.
    pub fn production() -> Result<Self, DownloadError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(300))
            .build()
            .map_err(|_| DownloadError::Transport)?;
        Ok(Self { client })
    }

    /// Wrap a caller-built client. CONTRACT: the client MUST use
    /// `redirect::Policy::none()` (and a bounded timeout), or the
    /// manual redirect recheck in `fetch` is defeated.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl PackageFetcher for ReqwestFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        panel_token: Option<Zeroizing<String>>,
        max_bytes: u64,
        trusted_origins: &'a [String],
    ) -> FetchFuture<'a> {
        Box::pin(async move {
            let mut current =
                reqwest::Url::parse(url).map_err(|_| DownloadError::UntrustedOrigin)?;
            validate_trusted_url(&current, trusted_origins)
                .map_err(|_| DownloadError::UntrustedOrigin)?;
            let mut redirects = 0_usize;
            loop {
                let mut req = self.client.get(current.clone());
                if let Some(token) = &panel_token {
                    req = req.bearer_auth(token.as_str());
                }
                let mut resp = req.send().await.map_err(|_| DownloadError::Transport)?;
                let status = resp.status();
                if status.is_redirection() {
                    redirects += 1;
                    if redirects > MAX_REDIRECTS {
                        return Err(DownloadError::TooManyRedirects);
                    }
                    let location = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or(DownloadError::BadStatus)?;
                    current = resolve_redirect(&current, location, trusted_origins)
                        .map_err(|_| DownloadError::UntrustedOrigin)?;
                    continue;
                }
                if status != reqwest::StatusCode::OK {
                    return Err(DownloadError::BadStatus);
                }
                // Stream with hard cap: abort the moment the count
                // would exceed the declared size (never buffer past
                // max_bytes; a single chunk is checked before copy).
                let mut body: Vec<u8> = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|_| DownloadError::Transport)? {
                    if body.len() as u64 + chunk.len() as u64 > max_bytes {
                        return Err(DownloadError::TooLarge);
                    }
                    body.extend_from_slice(&chunk);
                }
                return Ok(body);
            }
        })
    }
}
