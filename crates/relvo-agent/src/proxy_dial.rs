//! Control-plane proxy dialing and SPKI pinning.
//!
//! Two dialing paths, both in-process (never shell out):
//! - `reqwest` proxy support for the HTTPS enroll POST
//!   ([`reqwest_proxy`], redirects disabled by the enroll client builder).
//! - raw TCP dialing for the control stream: direct, HTTP `CONNECT`, or
//!   SOCKS5 ([`TcpControlDialer`]), with a cumulative dial timeout and
//!   bounded handshake reads. The returned stream is the *plaintext*
//!   stage: for `wss://` endpoints the production dialer
//!   ([`WssControlDialer`], `tls` module) layers `tokio-rustls` over
//!   this stage using [`pinned_client_config`], then the connection
//!   loop's client handshake upgrades the TLS stream via tungstenite
//!   (`conn::tungstenite`). `ws://` (loopback) stays on the plaintext
//!   stage and upgrades directly.
//!
//! SPKI pins are 64-char lowercase hex SHA-256 values over the leaf
//! SPKI DER (`docs/protocol.md` §4.1.7). Verification delegates to
//! `relvo_crypto::pinning::verify_spki_pin`, which compares in
//! constant time. A bare-IP panel has no meaningful DNS name, so the
//! pin (plus the private-CA chain check in the base verifier) is the
//! trust anchor there.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use relvo_crypto::ca::{MtlsPeerPolicy, NodeCertificate};
use relvo_crypto::pinning::verify_spki_pin;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{ControlProxyConfig, ProxyKind};
pub mod dial;
pub use dial::TcpControlDialer;

pub mod endpoint;
pub use endpoint::Endpoint;
pub mod tls;
pub use tls::WssControlDialer;
/// Cumulative budget for one proxy+TCP dial (all handshake stages).
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on the HTTP `CONNECT` response header block.
pub(super) const MAX_CONNECT_HEADER_BYTES: usize = 8 * 1024;

/// Redacted dial/preparation failure. Variants carry only coarse
/// classifications and I/O error kinds — never proxy URLs, credentials,
/// target hosts, or pin values — so `Display`/`Debug` are safe to log.
#[derive(Debug, thiserror::Error)]
pub enum ProxyDialError {
    /// Proxy or endpoint configuration is invalid.
    #[error("invalid proxy or endpoint configuration")]
    InvalidConfig,
    /// An SPKI pin is not exactly 64 lowercase hex chars.
    #[error("invalid SPKI pin")]
    InvalidPin,
    /// The cumulative dial deadline elapsed.
    #[error("proxy dial timed out")]
    Timeout,
    /// The proxy handshake was rejected or malformed.
    #[error("proxy handshake failed")]
    Handshake,
    /// TLS client configuration could not be built.
    #[error("tls client configuration failed")]
    TlsConfig,
    /// The TLS handshake with the panel failed (chain, name or pin).
    #[error("tls handshake failed")]
    TlsHandshake,
    /// A plaintext staging dialer was asked to serve a `wss` endpoint.
    #[error("plaintext dialer cannot serve wss endpoints")]
    WssRequiresTls,
    /// Underlying I/O failed with this error kind.
    #[error("i/o error: {0:?}")]
    Io(io::ErrorKind),
}

impl From<io::Error> for ProxyDialError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Lowercase-hex encode (pins, public keys). Hand-rolled: the agent
/// crate has no direct `hex` edge and the alphabet is trivial.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Result<u8, ProxyDialError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ProxyDialError::InvalidPin),
    }
}

/// Strict lowercase-hex decode: even length, `[0-9a-f]` only (uppercase
/// is rejected, matching the wire rule for pins and panel keys).
pub(crate) fn hex_decode_lower(input: &str) -> Result<Vec<u8>, ProxyDialError> {
    if !input.len().is_multiple_of(2) {
        return Err(ProxyDialError::InvalidPin);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?);
    }
    Ok(out)
}

/// Parse and validate one SPKI pin: exactly 64 lowercase hex chars.
pub fn parse_spki_pin(pin: &str) -> Result<[u8; 32], ProxyDialError> {
    if pin.len() != 64 {
        return Err(ProxyDialError::InvalidPin);
    }
    let decoded = hex_decode_lower(pin)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| ProxyDialError::InvalidPin)
}

/// Validate a pin list (each entry a valid lowercase-hex pin).
pub fn validate_spki_pins(pins: &[String]) -> Result<Vec<[u8; 32]>, ProxyDialError> {
    pins.iter().map(|pin| parse_spki_pin(pin)).collect()
}

/// Standard-alphabet base64 with padding. Hand-rolled (no direct
/// `base64` edge in the agent crate); used for PEM bodies and the
/// proxy `Basic` credential only.
#[must_use]
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((triple >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Forgiving base64 decode for PEM bodies (whitespace ignored).
#[allow(
    clippy::naive_bytecount,
    reason = "no bytecount edge; padding count over 4-byte chunks is trivial"
)]
#[allow(
    clippy::cast_possible_truncation,
    reason = "24-bit accumulator bytes are provably within u8"
)]
pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>, ProxyDialError> {
    fn value(byte: u8) -> Result<u32, ProxyDialError> {
        match byte {
            b'A'..=b'Z' => Ok(u32::from(byte - b'A')),
            b'a'..=b'z' => Ok(u32::from(byte - b'a' + 26)),
            b'0'..=b'9' => Ok(u32::from(byte - b'0' + 52)),
            b'+' => Ok(62),
            b'/' => Ok(63),
            b'=' => Ok(0),
            _ => Err(ProxyDialError::Handshake),
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(ProxyDialError::Handshake);
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        if pad > 2 {
            return Err(ProxyDialError::Handshake);
        }
        let n = (value(chunk[0])? << 18)
            | (value(chunk[1])? << 12)
            | (value(chunk[2])? << 6)
            | value(chunk[3])?;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad == 0 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// `ServerCertVerifier` wrapper: base (private-CA) verification first,
/// then constant-time SPKI pin comparison against any configured pin.
/// An empty pin list adds no extra check (protocol: empty = no pin).
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    base: Arc<dyn ServerCertVerifier>,
    pins: Vec<[u8; 32]>,
}

impl PinnedServerCertVerifier {
    #[must_use]
    pub fn new(base: Arc<dyn ServerCertVerifier>, pins: Vec<[u8; 32]>) -> Self {
        Self { base, pins }
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verified = self.base.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if self.pins.is_empty() {
            return Ok(verified);
        }
        // verify_spki_pin compares with subtle::ConstantTimeEq.
        if self
            .pins
            .iter()
            .any(|pin| verify_spki_pin(end_entity.as_ref(), pin).is_ok())
        {
            Ok(verified)
        } else {
            Err(TlsError::General("SPKI pin mismatch".to_string()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.base.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.base.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.base.supported_verify_schemes()
    }
}

/// Build the mTLS client config with SPKI pinning layered on the
/// private-CA verifier from `MtlsPeerPolicy`. This is the config
/// [`WssControlDialer`] passes to its `tokio-rustls` connector for
/// `wss://` endpoints; the base verifier (chain + name + CRL) runs
/// first and [`PinnedServerCertVerifier`] then requires the leaf
/// SPKI to match a configured pin when the pin list is non-empty.
/// There is no accept-any fallback: an empty pin list still requires
/// the private-CA chain check.
pub fn pinned_client_config(
    policy: &MtlsPeerPolicy,
    private_ca_pem: &str,
    identity: &NodeCertificate,
    pins: &[[u8; 32]],
) -> Result<ClientConfig, ProxyDialError> {
    let (mut config, base) = policy
        .client_config_with_verifier(private_ca_pem, identity)
        .map_err(|_| ProxyDialError::TlsConfig)?;
    config
        .dangerous()
        .set_certificate_verifier(Arc::new(PinnedServerCertVerifier::new(base, pins.to_vec())));
    Ok(config)
}

pub(super) fn bracket_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn percent_encode(value: &str) -> String {
    const HEXDIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEXDIGITS[usize::from(byte >> 4)] as char);
            out.push(HEXDIGITS[usize::from(byte & 0x0f)] as char);
        }
    }
    out
}

/// `reqwest` proxy for the control plane from operator config (never
/// panel-supplied). Supports HTTP `CONNECT` and SOCKS5 endpoints via
/// the workspace reqwest `socks` feature.
pub fn reqwest_proxy(config: &ControlProxyConfig) -> Result<reqwest::Proxy, ProxyDialError> {
    let scheme = match config.kind {
        ProxyKind::Http => "http",
        ProxyKind::Socks5 => "socks5",
    };
    let mut userinfo = String::new();
    if let Some(username) = &config.username {
        userinfo.push_str(&percent_encode(username));
        if let Some(password) = &config.password {
            userinfo.push(':');
            userinfo.push_str(&percent_encode(password));
        }
        userinfo.push('@');
    }
    let url = format!(
        "{scheme}://{userinfo}{}:{port}",
        bracket_host(&config.host),
        port = config.port
    );
    reqwest::Proxy::all(url).map_err(|_| ProxyDialError::InvalidConfig)
}

/// A dialed control stream (plaintext stage; TLS, when used, is
/// layered by the dialer implementation above this trait).
pub trait ControlStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ControlStream for T {}

pub type BoxedControlStream = Box<dyn ControlStream>;

/// Injected transport dialer: returns the dialed byte stream (plain
/// TCP for `ws://`, TLS-wrapped for `wss://` via
/// [`WssControlDialer`]); the connection loop layers the WebSocket
/// client handshake (tungstenite) over it. Tests may supply plain
/// loopback TCP via [`TcpControlDialer`]. `pins` are the currently
/// trusted SPKI pins (configured or rotated), passed per dial so
/// rotation takes effect on the next reconnect without rebuilding
/// the loop.
pub trait ControlDialer: Send + Sync {
    fn dial<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        pins: &'a [[u8; 32]],
    ) -> Pin<Box<dyn Future<Output = Result<BoxedControlStream, ProxyDialError>> + Send + 'a>>;
}
