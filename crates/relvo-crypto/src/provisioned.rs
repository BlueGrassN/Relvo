//! Opt-in role and assignment checks for operator-provisioned certificates.
//! These checks do not authenticate the provisioning source or replace TLS peer authentication.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::pkcs8::spki::der::{
    self, Decode, Reader, Tag,
    asn1::{AnyRef, BitStringRef, UintRef},
};
use rustls::{RootCertStore, pki_types::CertificateDer};
use x509_parser::{
    certificate::X509Certificate,
    oid_registry::{OID_X509_EXT_BASIC_CONSTRAINTS, OID_X509_EXT_KEY_USAGE},
};

use crate::{
    CryptoError,
    ca::{NodeCertificate, node_dns_name},
    parse_certificate,
};

fn invalid(reason: &'static str) -> CryptoError {
    CryptoError::Tls(reason.into())
}

fn basic_constraints_ca(value: &[u8]) -> der::Result<bool> {
    // from_der consumes the extension value; sequence consumes all its fields.
    AnyRef::from_der(value)?.sequence(|fields| {
        if fields.is_finished() {
            return Ok(false); // DER omits cA when it has its DEFAULT value FALSE.
        }
        if !bool::decode(fields)? {
            return Err(Tag::Boolean.non_canonical_error().into());
        }
        if !fields.is_finished() {
            // pathLenConstraint is an optional nonnegative INTEGER for a CA.
            UintRef::decode(fields)?;
        }
        Ok(true)
    })
}

fn key_cert_sign(value: &[u8]) -> Result<bool, CryptoError> {
    let usage = BitStringRef::from_der(value).map_err(|_| invalid("invalid keyUsage"))?;
    // RFC 5280 defines bits 0..=8 and requires at least one set bit. DER
    // omits trailing zero bits in a named bit list and zeroes the padding.
    if !(1..=9).contains(&usage.bit_len())
        || usage.raw_bytes().last().map(|b| b.trailing_zeros()) != Some(usage.unused_bits().into())
    {
        return Err(invalid("invalid keyUsage"));
    }
    Ok(usage.bits().nth(5).unwrap_or(false))
}

fn is_ca(cert: &X509Certificate<'_>) -> Result<bool, CryptoError> {
    let ca = cert
        .get_extension_unique(&OID_X509_EXT_BASIC_CONSTRAINTS)
        .map_err(|_| invalid("duplicate basicConstraints"))?
        .map(|ext| basic_constraints_ca(ext.value))
        .transpose()
        .map_err(|_| invalid("invalid basicConstraints"))?
        .unwrap_or(false);
    if let Some(usage) = cert
        .get_extension_unique(&OID_X509_EXT_KEY_USAGE)
        .map_err(|_| invalid("duplicate keyUsage"))?
    {
        let can_sign = key_cert_sign(usage.value)?;
        if ca && !can_sign {
            return Err(invalid("CA keyUsage lacks keyCertSign"));
        }
        if !ca && can_sign {
            return Err(invalid("non-CA keyUsage asserts keyCertSign"));
        }
    }
    Ok(ca)
}

/// Load a nonempty PEM bundle of CA certificates from a trusted operator.
/// Only certificate blocks and whitespace are allowed; one bad block rejects
/// the entire bundle. No issuer private key or Relvo-specific CA profile is needed.
pub fn ca_roots(pem: &str) -> Result<RootCertStore, CryptoError> {
    let mut roots = RootCertStore::empty();
    // Certificate-only PEM iterators silently skip other objects, including keys.
    let mut lines = pem.lines().map(str::trim_ascii).filter(|s| !s.is_empty());
    while let Some(header) = lines.next() {
        if header != "-----BEGIN CERTIFICATE-----" {
            return Err(invalid("CA bundle must contain only PEM certificates"));
        }
        let mut body = String::new();
        loop {
            match lines.next() {
                Some("-----END CERTIFICATE-----") => break,
                None => return Err(invalid("unterminated PEM certificate in CA bundle")),
                Some(line) => body.push_str(line),
            }
        }
        let der = STANDARD
            .decode(body)
            .map_err(|_| invalid("invalid PEM certificate in CA bundle"))?;
        let cert = parse_certificate(&der).map_err(|_| invalid("invalid X.509 CA certificate"))?;
        if !is_ca(&cert)? {
            return Err(invalid("CA bundle contains a non-CA certificate"));
        }
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| invalid("invalid CA trust anchor"))?;
    }
    if roots.is_empty() {
        return Err(invalid("empty CA bundle"));
    }
    Ok(roots)
}

/// Check the local leaf's single subject common name against its assigned node.
/// SAN aliases are not assignments. This does not check the private key, chain,
/// peer DNS name, validity period, or revocation status.
pub fn verify_assigned_node(identity: &NodeCertificate, node: [u8; 16]) -> Result<(), CryptoError> {
    verify_assigned_node_der(identity.certificate_der().as_ref(), node)
}

/// Check the assignment and leaf role of a complete DER certificate. When used
/// for a remote peer, the handshake must also authenticate the chain and name.
pub fn verify_assigned_node_der(der: &[u8], node: [u8; 16]) -> Result<(), CryptoError> {
    let cert = parse_certificate(der).map_err(|_| invalid("invalid X.509 node certificate"))?;
    if is_ca(&cert)? {
        return Err(invalid("a CA certificate cannot be a local node identity"));
    }
    let mut names = cert.subject().iter_common_name();
    let (Some(name), None) = (names.next(), names.next()) else {
        return Err(invalid("node subject must have exactly one common name"));
    };
    let name = name
        .as_str()
        .map_err(|_| invalid("invalid node subject common name"))?;
    if name != node_dns_name(node) {
        return Err(invalid(
            "node subject common name differs from assigned node",
        ));
    }
    Ok(())
}
