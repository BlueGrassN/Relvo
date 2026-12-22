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
use std::sync::Arc;

use crate::enroll::EnrolledIdentity;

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
    cache: Option<(reqwest::Url, Arc<EnrolledIdentity>)>,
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
        Ok(Self::new(client))
    }

    /// Wrap a caller-built client. CONTRACT: the client MUST use
    /// `redirect::Policy::none()` (and a bounded timeout), or the
    /// manual redirect recheck in `fetch` is defeated.
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            cache: None,
        }
    }

    /// Bind the existing package-cache protocol to the exact enrolled
    /// origin and mount path. Only the original signed URL may request it.
    pub(crate) fn for_panel(
        base: &str,
        identity: Arc<EnrolledIdentity>,
    ) -> Result<Self, DownloadError> {
        crate::config::validate_https_origin(base).map_err(|_| DownloadError::UntrustedOrigin)?;
        let base = reqwest::Url::parse(base).map_err(|_| DownloadError::UntrustedOrigin)?;
        let mut fetcher = Self::production()?;
        fetcher.cache = Some((base, identity));
        Ok(fetcher)
    }
}

fn cache_name<'a>(base: &reqwest::Url, url: &'a reqwest::Url) -> Option<&'a str> {
    if url.origin() != base.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let name = url
        .path()
        .strip_prefix(base.path().trim_end_matches('/'))?
        .strip_prefix("/install/")?;
    (!name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b)))
    .then_some(name)
}

fn signed_request(
    request: reqwest::RequestBuilder,
    name: &str,
    node: uuid::Uuid,
    key: &relvo_crypto::ed25519::SigningKey,
    ts: i64,
) -> reqwest::RequestBuilder {
    let payload = format!("relvo-pkg-v1|{name}|{ts}");
    let signature = relvo_crypto::ed25519::sign(key, payload.as_bytes());
    request
        .header("x-agent-node-id", node.to_string())
        .header("x-agent-timestamp", ts.to_string())
        .header(
            "x-agent-signature",
            crate::proxy_dial::hex_encode(&signature),
        )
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
                } else if redirects == 0
                    && let Some((base, identity)) = &self.cache
                    && let Some(name) = cache_name(base, &current)
                {
                    req = signed_request(
                        req,
                        name,
                        identity.node_id,
                        &identity.signing_key,
                        crate::conn::now_unix(),
                    );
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

#[cfg(test)]
mod tests {
    use super::{cache_name, signed_request};
    use relvo_crypto::ed25519;
    use reqwest::Url;
    use uuid::Uuid;

    #[test]
    fn only_exact_enrolled_package_path_gets_a_node_signature() {
        let base = Url::parse("https://site.test:4443/panel/").unwrap();
        for bad in [
            "https://site.test:4443/install/name",
            "https://site.test:4443/panel2/install/name",
            "https://site.test:4443/panel/install/name?query",
            "https://site.test:4443/panel/install/name%2Fother",
            "https://site.test:4443/panel/install/.file",
            "https://site.test:4443/panel/install/name/else",
            "https://site.test/panel/install/name",
            "https://other.test:4443/panel/install/name",
        ] {
            assert!(cache_name(&base, &Url::parse(bad).unwrap()).is_none());
        }
        let package = base.join("install/relvo-agent-linux-amd64").unwrap();
        let name = cache_name(&base, &package).unwrap();
        let key = ed25519::generate_keypair().unwrap();
        let node = Uuid::new_v4();
        #[expect(deprecated, reason = "Relvo selects the ring provider for musl builds")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let req = signed_request(
            reqwest::Client::new().get(package.clone()),
            name,
            node,
            &key,
            15,
        )
        .build()
        .unwrap();
        let headers = req.headers();
        assert_eq!(headers["x-agent-node-id"], node.to_string());
        assert_eq!(headers["x-agent-timestamp"], "15");
        let sig =
            crate::proxy_dial::hex_decode_lower(headers["x-agent-signature"].to_str().unwrap())
                .unwrap();
        ed25519::verify(
            &key.verifying_key(),
            b"relvo-pkg-v1|relvo-agent-linux-amd64|15",
            &sig.try_into().unwrap(),
        )
        .unwrap();
    }
}
