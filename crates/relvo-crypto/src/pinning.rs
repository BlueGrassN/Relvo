use ring::digest::{SHA256, digest};
use subtle::ConstantTimeEq;

use crate::{CryptoError, parse_certificate};

/// Hash the full DER `SubjectPublicKeyInfo`, including its algorithm identifier.
pub fn spki_sha256(certificate_der: &[u8]) -> Result<[u8; 32], CryptoError> {
    let certificate = parse_certificate(certificate_der)?;
    digest(&SHA256, certificate.public_key().raw)
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::Tls("unexpected SHA-256 digest size".into()))
}

pub fn verify_spki_pin(certificate_der: &[u8], expected: &[u8; 32]) -> Result<(), CryptoError> {
    if bool::from(spki_sha256(certificate_der)?.ct_eq(expected)) {
        Ok(())
    } else {
        Err(CryptoError::PinMismatch)
    }
}
