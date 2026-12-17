#![forbid(unsafe_code)]

pub mod aead;
pub mod ca;
pub mod cdn_token;
pub mod crl;
pub mod ed25519;
pub mod password;
pub mod pinning;
pub mod provisioned;
pub mod upgrade_signing;

pub use zeroize::Zeroizing;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("timestamp outside allowed clock skew window")]
    ClockSkewExceeded,
    #[error("replayed nonce rejected")]
    ReplayedNonce,
    #[error("certificate revoked: {0}")]
    CertificateRevoked(String),
    #[error("pin verification failed")]
    PinMismatch,
    #[error("aead authentication failed")]
    AeadFailed,
    #[error("malformed token: {0}")]
    MalformedToken(String),
    #[error("password hash failed: {0}")]
    PasswordHash(String),
    #[error("x509/tls error: {0}")]
    Tls(String),
}

fn random_bytes<const N: usize>() -> Result<[u8; N], ring::error::Unspecified> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes)?;
    Ok(bytes)
}

fn parse_certificate(
    der: &[u8],
) -> Result<x509_parser::certificate::X509Certificate<'_>, CryptoError> {
    let (remaining, certificate) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| CryptoError::Tls(error.to_string()))?;
    if !remaining.is_empty() {
        return Err(CryptoError::Tls("trailing bytes in certificate DER".into()));
    }
    Ok(certificate)
}
