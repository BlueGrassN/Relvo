//! S3-compatible `PUT` backup pusher (AWS `SigV4`; works with
//! Cloudflare R2 and other S3-compatible stores).
//!
//! Signing is hand-rolled per the `SigV4` specification over
//! `hmac`+`sha2` (workspace pins): virtual-hosted style
//! (`{bucket}.{host}`) by default, path-style for IP endpoints or
//! when `path_style` is set (loopback tests, some LAN stores).

use super::{
    MAX_BUNDLE_BYTES, bad, ensure_push_success, http_client, internal, read_bounded_async,
    uri_encode_segment, validate_file_name,
};
use crate::error::ApiError;
use crate::services::auth::sha256::hex_encode;
pub use crate::services::auth::sha256::sha256_hex;
use hmac::{Hmac, KeyInit, Mac};
use relvo_crypto::Zeroizing;
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

/// S3 sink configuration. Secret key is zeroizing + redacted.
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub path_style: bool,
    pub timeout_secs: u64,
}
impl S3Config {
    #[must_use]
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            prefix: String::new(),
            region: "us-east-1".to_owned(),
            access_key_id: access_key_id.into(),
            secret_access_key: Zeroizing::new(secret_access_key.into()),
            path_style: false,
            timeout_secs: 120,
        }
    }
    fn validate(&self) -> Result<(), ApiError> {
        if self.bucket.is_empty()
            || self.bucket.len() > 63
            || self
                .bucket
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/')
        {
            return Err(bad("invalid S3 bucket"));
        }
        if self.access_key_id.is_empty() || self.secret_access_key.is_empty() {
            return Err(bad("invalid S3 credentials"));
        }
        if self.region.is_empty()
            || self
                .region
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(bad("invalid S3 region"));
        }
        Ok(())
    }
    fn object_key(&self, file_name: &str) -> Result<String, ApiError> {
        validate_file_name(file_name)?;
        let prefix = self.prefix.trim_matches('/');
        if prefix.chars().any(char::is_control) {
            return Err(bad("invalid S3 prefix"));
        }
        Ok(if prefix.is_empty() {
            file_name.to_owned()
        } else {
            format!("{prefix}/{file_name}")
        })
    }
}
impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("path_style", &self.path_style)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    // `new_from_slice` accepts any key length for HMAC-SHA256; the
    // hashed-key fallback keeps this helper total (never panics).
    let hashed;
    let mut mac = if let Ok(mac) = HmacSha256::new_from_slice(key) {
        mac
    } else {
        hashed = Sha256::digest(key);
        match HmacSha256::new_from_slice(&hashed) {
            Ok(mac) => mac,
            Err(_) => return Sha256::digest(data).to_vec(),
        }
    };
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}
fn derive_signing_key(secret: &str, date: &str, region: &str) -> Zeroizing<Vec<u8>> {
    let seed = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = Zeroizing::new(hmac_sha256(seed.as_bytes(), date.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_region, b"s3"));
    Zeroizing::new(hmac_sha256(&k_service, b"aws4_request"))
}
/// `SigV4` canonical request for our fixed `PUT` shape. Pure.
#[must_use]
pub fn canonical_request(
    host: &str,
    canonical_uri: &str,
    payload_hash: &str,
    amz_date: &str,
) -> String {
    format!(
        "PUT\n{canonical_uri}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\n\
         x-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload_hash}"
    )
}
/// `SigV4` authorization header for fixed inputs. Pure (the date is
/// injected); `amz_date` is `YYYYMMDDTHHMMSSZ`.
#[must_use]
pub fn authorization_header(
    cfg: &S3Config,
    host: &str,
    canonical_uri: &str,
    payload_hash: &str,
    amz_date: &str,
) -> String {
    let date = amz_date.get(..8).unwrap_or_default();
    let scope = format!("{date}/{}/s3/aws4_request", cfg.region);
    let canonical = canonical_request(host, canonical_uri, payload_hash, amz_date);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let signature = hex_encode(&hmac_sha256(
        &derive_signing_key(&cfg.secret_access_key, date, &cfg.region),
        string_to_sign.as_bytes(),
    ));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={signature}",
        cfg.access_key_id
    )
}
fn host_header(url: &reqwest::Url, bucket: Option<&str>) -> String {
    let host = url.host_str().unwrap_or_default();
    let authority = match bucket {
        Some(bucket) => format!("{bucket}.{host}"),
        None => host.to_owned(),
    };
    match url.port() {
        Some(port)
            if !((url.scheme() == "https" && port == 443)
                || (url.scheme() == "http" && port == 80)) =>
        {
            format!("{authority}:{port}")
        }
        _ => authority,
    }
}
fn encode_path(key: &str) -> String {
    key.split('/')
        .map(uri_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}
/// Pure request construction (offline-testable) with an injected
/// timestamp: signed `PUT` with payload-hash headers.
pub fn build_request(
    cfg: &S3Config,
    file_name: &str,
    bytes: &[u8],
    amz_date: &str,
) -> Result<reqwest::Request, ApiError> {
    cfg.validate()?;
    if amz_date.len() != 16 || !amz_date.ends_with('Z') {
        return Err(bad("invalid S3 timestamp"));
    }
    let endpoint = reqwest::Url::parse(&cfg.endpoint).map_err(|_| bad("invalid S3 endpoint"))?;
    let loopback = matches!(endpoint.host_str(), Some("127.0.0.1" | "::1" | "localhost"));
    if endpoint.scheme() != "https" && !(endpoint.scheme() == "http" && loopback) {
        return Err(bad("S3 endpoint must use HTTPS"));
    }
    let key = cfg.object_key(file_name)?;
    let host_is_ip = endpoint
        .host_str()
        .is_some_and(|h| h.parse::<std::net::IpAddr>().is_ok());
    let path_style = cfg.path_style || host_is_ip;
    let (url, host) = if path_style {
        let url = format!(
            "{}://{}{}/{}/{}",
            endpoint.scheme(),
            endpoint.host_str().unwrap_or_default(),
            endpoint
                .port()
                .map_or_else(String::new, |p| format!(":{p}")),
            uri_encode_segment(&cfg.bucket),
            encode_path(&key)
        );
        (url, host_header(&endpoint, None))
    } else {
        let url = format!(
            "{}://{}.{}{}/{}",
            endpoint.scheme(),
            uri_encode_segment(&cfg.bucket),
            endpoint.host_str().unwrap_or_default(),
            endpoint
                .port()
                .map_or_else(String::new, |p| format!(":{p}")),
            encode_path(&key)
        );
        (url, host_header(&endpoint, Some(&cfg.bucket)))
    };
    let url = reqwest::Url::parse(&url).map_err(|_| bad("invalid S3 object URL"))?;
    let canonical_uri = url.path().to_owned();
    let payload_hash = sha256_hex(bytes);
    let authorization = authorization_header(cfg, &host, &canonical_uri, &payload_hash, amz_date);
    let mut request = reqwest::Request::new(reqwest::Method::PUT, url);
    let headers = request.headers_mut();
    for (name, value) in [
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date),
    ] {
        let value = reqwest::header::HeaderValue::from_str(value)
            .map_err(|_| internal("S3 request build failed"))?;
        headers.insert(name, value);
    }
    let authorization = reqwest::header::HeaderValue::from_str(&authorization)
        .map_err(|_| internal("S3 request build failed"))?;
    headers.insert(reqwest::header::AUTHORIZATION, authorization);
    *request.timeout_mut() = Some(Duration::from_secs(cfg.timeout_secs.max(1)));
    *request.body_mut() = Some(bytes.to_vec().into());
    Ok(request)
}
/// Push in-memory backup bytes to S3/R2. The client is built
/// internally via [`http_client`] (redirects disabled).
pub async fn push_bytes(cfg: &S3Config, file_name: &str, bytes: &[u8]) -> Result<(), ApiError> {
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let request = build_request(cfg, file_name, bytes, &amz_date)?;
    let response = http_client()?
        .execute(request)
        .await
        .map_err(|_| internal("S3 push failed"))?;
    ensure_push_success(response, "s3").await
}
/// Push a backup file (bounded read at the `RVBK1` cap).
pub async fn push_file(cfg: &S3Config, file_name: &str, path: &Path) -> Result<(), ApiError> {
    let bytes = read_bounded_async(path, MAX_BUNDLE_BYTES).await?;
    push_bytes(cfg, file_name, &bytes).await
}
