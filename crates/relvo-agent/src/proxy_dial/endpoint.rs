//! Parsed control endpoint (dial target + TLS server name).
//! Extracted from `proxy_dial.rs` for the per-file line cap.

use super::ProxyDialError;

/// A parsed control endpoint: dial target plus TLS server name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Original URL text (never logged by this crate's errors).
    pub url: String,
    /// URL scheme (`ws` or `wss`), retained so plaintext dialers can
    /// fail closed instead of silently downgrading `wss` endpoints.
    pub scheme: String,
    /// Host for TCP dialing (DNS name or IP literal text, never
    /// bracketed: an IPv6 literal from the URL loses its `[`/`]`
    /// so `IpAddr`/`ServerName` parsing and direct dials work;
    /// authority forms re-add brackets where required).
    pub host: String,
    /// TCP port (explicit, else 443 for `wss`, 80 for `ws`).
    pub port: u16,
    /// TLS SNI / certificate name (equals `host`, unbracketed;
    /// bare-IP endpoints rely on IP SANs plus the SPKI pin and
    /// private-CA chain).
    pub server_name: String,
    /// Request path (+query), default `/`.
    pub path: String,
}

impl Endpoint {
    /// Parse `ws`/`wss` endpoint text. Userinfo is rejected (no
    /// credentials in URLs); a host is required.
    pub fn parse(raw: &str) -> Result<Self, ProxyDialError> {
        let url = reqwest::Url::parse(raw).map_err(|_| ProxyDialError::InvalidConfig)?;
        if !matches!(url.scheme(), "wss" | "ws") || url.username() != "" || url.password().is_some()
        {
            return Err(ProxyDialError::InvalidConfig);
        }
        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or(ProxyDialError::InvalidConfig)?;
        // `Url::host_str` serializes IPv6 literals bracketed
        // ("[2001:db8::1]"); strip the brackets so every consumer
        // downstream (ServerName, TcpStream::connect, SOCKS5 IP
        // encoding) sees a plain IP literal. CONNECT/WS authority
        // forms re-add brackets via `bracket_host`/':' checks.
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if host.is_empty() {
            return Err(ProxyDialError::InvalidConfig);
        }
        let port = url
            .port()
            .unwrap_or(if url.scheme() == "wss" { 443 } else { 80 });
        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        Ok(Self {
            url: raw.to_string(),
            scheme: url.scheme().to_string(),
            host: host.to_string(),
            port,
            server_name: host.to_string(),
            path,
        })
    }
}
