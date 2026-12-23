//! The authenticated package cache serves the installer script and binaries
//! at `GET {secret}/install.sh` and `GET {secret}/install/{name}`.
//!
//! Gate (either credential; failure ⇒ disguised 404, never an
//! envelope, so scanners learn nothing):
//! - **Install token** — an unconsumed, unexpired enrollment
//!   token presented as `Authorization: Bearer <t>` or
//!   `X-Relvo-Install-Token`. Verified by hash lookup *without*
//!   consuming: the same token is consumed exactly once by the
//!   agent enrollment itself, and downloads (script, binary,
//!   retries) happen before enrollment completes. The 15-minute
//!   token TTL bounds the exposure window.
//! - **Agent Ed25519 signature**: an already-enrolled node signing
//!   `relvo-pkg-v1|<name>|<unix_ts>` with headers
//!   `X-Agent-Node-Id`, `X-Agent-Timestamp`, `X-Agent-Signature`
//!   (hex). Timestamp freshness is ±300s against panel time.
//!
//! Cache: files are served from the configured offline directory.
//! On a miss with an https upstream mirror configured, the
//! artifact is streamed (hard `MAX+1` abort, never buffered
//! unbounded), its sha256 must match the **operator pin** in
//! config (`pkg_upstream_sha256`, the trust anchor) and, when a
//! sidecar is present, the upstream `<name>.sha256` cross-check;
//! a mismatch of either fails closed. Only then is it stored
//! (tmp + rename) and served — verify-then-store, never proxy
//! unauthenticated bytes. No upload/intake admin API is spec'd;
//! operators populate the directory out of band.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use uuid::Uuid;

use relvo_panel_core::entity::{enroll_token, node};
use relvo_panel_core::services::auth::sha256::{hex_decode as hex_decode_loose, sha256_hex};
use relvo_panel_core::services::node::hash_enroll_token;
use relvo_panel_core::state::AppState;

use crate::assets::disguised_not_found;

/// Cache configuration (inserted as an axum `Extension`).
#[derive(Debug, Clone)]
pub struct PkgCacheConfig {
    /// Offline mirror directory.
    pub dir: PathBuf,
    /// Optional upstream mirror base URL (https; config-validated).
    pub upstream_url: Option<String>,
    /// Operator sha256 pins keyed by artifact name (trust anchor).
    pub upstream_pins: std::collections::HashMap<String, String>,
    /// Absolute public base (`scheme://host[/secret]`) for the
    /// operator-supplied install clients. The built-in script is static
    /// and accepts its exact origin from the issued command.
    pub public_base: Option<String>,
}

/// Shared cache configuration handle.
pub type SharedPkgCache = Arc<PkgCacheConfig>;

/// Hard cap for one cached artifact (bounded reads/writes).
pub const MAX_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;
/// Allowed clock skew for signed agent requests.
const SIGNATURE_MAX_SKEW_SECS: i64 = 300;
/// Upstream fetch timeout.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

/// `GET {secret}/install.sh`.
pub async fn install_script_handler(
    State(state): State<AppState>,
    Extension(pkg): Extension<SharedPkgCache>,
    headers: HeaderMap,
) -> Response {
    if !gate(&state, &pkg, &headers, "install.sh").await {
        return disguised_not_found();
    }
    let local = pkg.dir.join("install.sh");
    if let Some(bytes) = read_local(&local, 512 * 1024).await {
        return script_response(bytes);
    }
    if let Some(bytes) = fetch_upstream_capped(&pkg, "install.sh", 512 * 1024).await {
        return script_response(bytes);
    }
    script_response(include_bytes!("../../../deploy/install.sh").to_vec())
}

/// `GET {secret}/install/{name}`.
pub async fn binary_handler(
    State(state): State<AppState>,
    Extension(pkg): Extension<SharedPkgCache>,
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if !valid_artifact_name(&name) {
        return disguised_not_found();
    }
    if !gate(&state, &pkg, &headers, &name).await {
        return disguised_not_found();
    }
    // Reserved virtual artifact: never load this signing identity from a
    // mirror. It is the public key of this provisioned panel (NOT the
    // independent release-signing key).
    if name == "panel-ed25519.pub" {
        return match &state.ca_service {
            Some(ca) => binary_response(&name, ca.panel_public_key_hex().into_bytes()),
            None => disguised_not_found(),
        };
    }
    // Distribute the locally configured pin, not an untrusted mirror's
    // idea of its own checksum. Offline operators may also stage sidecars.
    if let Some(pin) = name
        .strip_suffix(".sha256")
        .and_then(|n| pkg.upstream_pins.get(n))
    {
        return binary_response(&name, format!("{pin}\n").into_bytes());
    }
    let local = pkg.dir.join(&name);
    if let Some(bytes) = read_local(&local, MAX_ARTIFACT_BYTES).await {
        if pkg
            .upstream_pins
            .get(&name)
            .is_some_and(|pin| !sha256_hex(&bytes).eq_ignore_ascii_case(pin))
        {
            return disguised_not_found();
        }
        return binary_response(&name, bytes);
    }
    // A configured upstream pin remains authoritative; the embedded bytes
    // are a fallback for fresh installs and direct single-file Panel runs.
    if let Ok(Some(bytes)) = crate::embedded_agents::artifact(&name)
        && pkg
            .upstream_pins
            .get(&name)
            .is_none_or(|pin| sha256_hex(&bytes).eq_ignore_ascii_case(pin))
    {
        return binary_response(&name, bytes);
    }
    if let Some(bytes) = fetch_upstream(&pkg, &name).await {
        return binary_response(&name, bytes);
    }
    disguised_not_found()
}

/// Check the file descriptor (not a prior path lookup) and bound growth
/// between stat and read. Static installer scripts have a smaller limit.
async fn read_local(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt as _;
    let meta = tokio::fs::symlink_metadata(path).await.ok()?;
    if !meta.is_file() || meta.len() > cap as u64 {
        return None;
    }
    let f = tokio::fs::File::open(path).await.ok()?;
    let meta = f.metadata().await.ok()?;
    if !meta.is_file() || meta.len() > cap as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    f.take(cap as u64 + 1).read_to_end(&mut bytes).await.ok()?;
    (bytes.len() <= cap).then_some(bytes)
}

fn script_response(bytes: Vec<u8>) -> Response {
    artifact_response("text/x-shellscript; charset=utf-8", bytes)
}

fn binary_response(name: &str, bytes: Vec<u8>) -> Response {
    let content_type = mime_guess::from_path(name).first_or_octet_stream();
    artifact_response(content_type.as_ref(), bytes)
}

fn artifact_response(content_type: &str, bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "private, no-store, no-transform"),
        ],
        bytes,
    )
        .into_response()
}

/// Artifact names: single segment, no traversal, no leading dot.
#[must_use]
pub fn valid_artifact_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Extract a presented install token, if any.
fn presented_token(headers: &HeaderMap) -> Option<String> {
    if let Some(token) = headers
        .get("x-relvo-install-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        return Some(token.to_owned());
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())?;
    bearer
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(ToOwned::to_owned)
}

/// Either-credential gate. All failures collapse to `false`
/// (callers answer with the disguised 404).
async fn gate(state: &AppState, _pkg: &PkgCacheConfig, headers: &HeaderMap, name: &str) -> bool {
    if let Some(token) = presented_token(headers)
        && verify_install_token(&state.db, &token).await
    {
        return true;
    }
    verify_agent_signature(&state.db, headers, name).await
}

/// Hash-lookup validity check for an enrollment/install token:
/// known hash, not consumed, not expired. Deliberately does NOT
/// consume (see module docs).
async fn verify_install_token(db: &DatabaseConnection, token: &str) -> bool {
    let token_hash = hash_enroll_token(token.trim());
    let row = enroll_token::Entity::find()
        .filter(enroll_token::Column::TokenHash.eq(token_hash))
        .one(db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else { return false };
    row.consumed_at.is_none() && row.expires_at > Utc::now()
}

/// Ed25519 signature gate for already-enrolled agents.
async fn verify_agent_signature(db: &DatabaseConnection, headers: &HeaderMap, name: &str) -> bool {
    let (Some(node_text), Some(ts_text), Some(sig_hex)) = (
        header_str(headers, "x-agent-node-id"),
        header_str(headers, "x-agent-timestamp"),
        header_str(headers, "x-agent-signature"),
    ) else {
        return false;
    };
    let Ok(node_id) = Uuid::parse_str(node_text.trim()) else {
        return false;
    };
    let Ok(ts) = ts_text.trim().parse::<i64>() else {
        return false;
    };
    if (Utc::now().timestamp() - ts).abs() > SIGNATURE_MAX_SKEW_SECS {
        return false;
    }
    let Some(row) = node::Entity::find_by_id(node_id)
        .one(db)
        .await
        .ok()
        .flatten()
    else {
        return false;
    };
    let Ok(verifying) = relvo_crypto::ed25519::public_key_from_hex(&row.ed25519_pubkey) else {
        return false;
    };
    let Some(signature) = hex_decode_loose(sig_hex.trim()) else {
        return false;
    };
    let Ok(signature_array) = <[u8; 64]>::try_from(signature.as_slice()) else {
        return false;
    };
    let payload = format!("relvo-pkg-v1|{name}|{ts}");
    relvo_crypto::ed25519::verify(&verifying, payload.as_bytes(), &signature_array).is_ok()
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(ToOwned::to_owned)
}

/// Ensure a rustls crypto provider exists before building a
/// reqwest client (`rustls-no-provider` panics otherwise).
/// Production installs ring in `main`; this makes the fetch path
/// safe standalone (tests, embedding) and costs one atomic check.
#[expect(deprecated, reason = "Relvo selects the ring provider for musl builds")]
fn ensure_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Fetch `<name>` from the upstream mirror and store it only if
/// verified. Trust anchor is the operator-configured sha256 pin;
/// a present upstream sidecar is an additional cross-check
/// (mismatch of either fails). The body is streamed with a hard
/// cap — never buffered unbounded. Any failure ⇒ `None`, nothing
/// stored.
async fn fetch_upstream(pkg: &PkgCacheConfig, name: &str) -> Option<Vec<u8>> {
    fetch_upstream_capped(pkg, name, MAX_ARTIFACT_BYTES).await
}

/// [`fetch_upstream`] with an explicit byte cap (test seam).
async fn fetch_upstream_capped(
    pkg: &PkgCacheConfig,
    name: &str,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    use futures_util::StreamExt as _;

    let base = pkg.upstream_url.as_deref()?.trim_end_matches('/');
    // Defense in depth (config validation is the https gate):
    // plain-http mirrors are refused unless they are loopback
    // test servers.
    if let Some(rest) = base.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or_default();
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let host = if let Some(end) = authority.strip_prefix('[').and_then(|a| a.find(']')) {
            &authority[..end + 2]
        } else {
            authority.split(':').next().unwrap_or_default()
        };
        if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
            tracing::warn!(artifact = %name, "refusing non-https upstream mirror");
            return None;
        }
    }
    let pin = pkg.upstream_pins.get(name)?.to_ascii_lowercase();
    ensure_ring_provider();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(UPSTREAM_TIMEOUT)
        .build()
        .ok()?;
    let response = client
        .get(format!("{base}/{name}"))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    // Streamed, hard-capped read: abort the moment the cap is
    // exceeded; bytes past the cap are never buffered or stored.
    let mut bytes: Vec<u8> = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if bytes.len() + chunk.len() > max_bytes {
            tracing::warn!(artifact = %name, cap = max_bytes, "upstream artifact exceeds cap; aborting fetch");
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let actual = sha256_hex(&bytes);
    if actual != pin {
        tracing::warn!(artifact = %name, "upstream artifact sha256 does not match operator pin; refusing to store");
        return None;
    }
    // Sidecar cross-check (advisory anchor is the pin above):
    // when the sidecar is fetchable, its digest must also match.
    if let Ok(sidecar_resp) = client.get(format!("{base}/{name}.sha256")).send().await
        && let Ok(sidecar_resp) = sidecar_resp.error_for_status()
    {
        let mut sidecar = Vec::new();
        let mut side_stream = sidecar_resp.bytes_stream();
        let mut oversized = false;
        while let Some(chunk) = side_stream.next().await {
            match chunk {
                Ok(chunk) if sidecar.len() + chunk.len() <= 8192 => {
                    sidecar.extend_from_slice(&chunk);
                }
                _ => {
                    oversized = true;
                    break;
                }
            }
        }
        if oversized {
            tracing::warn!(artifact = %name, "upstream sidecar oversized; refusing to store");
            return None;
        }
        let text = String::from_utf8_lossy(&sidecar);
        if !text
            .split_whitespace()
            .next()
            .is_some_and(|token| token.eq_ignore_ascii_case(&actual))
        {
            tracing::warn!(artifact = %name, "upstream sidecar sha256 mismatch; refusing to store");
            return None;
        }
    }
    // Verify-then-store: tmp file + rename in the same directory.
    tokio::fs::create_dir_all(&pkg.dir).await.ok()?;
    let tmp = pkg.dir.join(format!(".{name}.{}.tmp", Uuid::new_v4()));
    tokio::fs::write(&tmp, &bytes).await.ok()?;
    tokio::fs::rename(&tmp, pkg.dir.join(name)).await.ok()?;
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_names_are_sanitized() {
        assert!(valid_artifact_name("relvo-agent"));
        assert!(valid_artifact_name("relvo-agent-1.0_linux-amd64.tar.gz"));
        for bad in ["", ".hidden", "../x", "a/b", "a\\b", "a..b", "a b"] {
            assert!(!valid_artifact_name(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn hex_decoder_round_trips() {
        assert_eq!(hex_decode_loose("00ff10"), Some(vec![0x00, 0xff, 0x10]));
        assert_eq!(hex_decode_loose("xyz"), None);
        assert_eq!(hex_decode_loose("0"), None);
    }

    /// Minimal raw HTTP/1.1 origin for upstream-fetch tests:
    /// serves `path -> body` for a bounded number of connections.
    async fn serve_bodies(bodies: Vec<(String, Vec<u8>)>) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 2048];
                let Ok(n) = stream.read(&mut buf).await else {
                    continue;
                };
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .trim_start_matches('/')
                    .to_owned();
                let body = bodies
                    .iter()
                    .find(|(p, _)| p == &path)
                    .map_or_else(Vec::new, |(_, b)| b.clone());
                let status = if bodies.iter().any(|(p, _)| p == &path) {
                    "200 OK"
                } else {
                    "404 Not Found"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn test_pkg(dir: PathBuf, base: String, pins: Vec<(String, String)>) -> PkgCacheConfig {
        PkgCacheConfig {
            dir,
            upstream_url: Some(base),
            upstream_pins: pins.into_iter().collect(),
            public_base: None,
        }
    }

    #[tokio::test]
    async fn upstream_oversized_stream_aborts_before_store() {
        let body = vec![b'x'; 100];
        let (base, server) = serve_bodies(vec![("relvo-agent".to_owned(), body.clone())]).await;
        let dir = std::env::temp_dir().join(format!("relvo-pkg-over-{}", uuid::Uuid::new_v4()));
        let pkg = test_pkg(
            dir.clone(),
            base,
            vec![("relvo-agent".to_owned(), sha256_hex(&body))],
        );
        // Cap 8 bytes « 100-byte body (pin matches!): streaming
        // abort must fire and nothing may be stored.
        let fetched = fetch_upstream_capped(&pkg, "relvo-agent", 8).await;
        assert!(fetched.is_none(), "oversized stream must abort");
        assert!(!dir.join("relvo-agent").exists(), "nothing stored");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upstream_pin_mismatch_rejected_even_with_matching_sidecar() {
        let body = b"FAKEBIN".to_vec();
        let sidecar = format!("{}\n", sha256_hex(&body)).into_bytes();
        let (base, server) = serve_bodies(vec![
            ("relvo-agent".to_owned(), body.clone()),
            ("relvo-agent.sha256".to_owned(), sidecar),
        ])
        .await;
        let dir = std::env::temp_dir().join(format!("relvo-pkg-pin-{}", uuid::Uuid::new_v4()));
        let wrong_pin = sha256_hex(b"OTHER-BYTES");
        let pkg = test_pkg(
            dir.clone(),
            base,
            vec![("relvo-agent".to_owned(), wrong_pin)],
        );
        let fetched = fetch_upstream(&pkg, "relvo-agent").await;
        assert!(fetched.is_none(), "pin mismatch must fail closed");
        assert!(!dir.join("relvo-agent").exists(), "nothing stored");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upstream_pin_and_sidecar_match_stores_and_serves() {
        let body = b"FAKEBIN".to_vec();
        let sidecar = format!("{}\n", sha256_hex(&body)).into_bytes();
        let (base, server) = serve_bodies(vec![
            ("relvo-agent".to_owned(), body.clone()),
            ("relvo-agent.sha256".to_owned(), sidecar),
        ])
        .await;
        let dir = std::env::temp_dir().join(format!("relvo-pkg-ok-{}", uuid::Uuid::new_v4()));
        let pkg = test_pkg(
            dir.clone(),
            base.clone(),
            vec![("relvo-agent".to_owned(), sha256_hex(&body))],
        );
        let fetched = fetch_upstream(&pkg, "relvo-agent").await;
        assert_eq!(fetched.expect("verified fetch"), body);
        assert_eq!(
            std::fs::read(dir.join("relvo-agent")).expect("stored"),
            body
        );
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
