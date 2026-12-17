//! Minimal PKCS#10 CSR minting for Ed25519 node keys.
//!
//! The agent crate has no direct `rcgen` edge, and enrollment needs
//! exactly one CSR shape: version 0, subject `CN=relvo-agent`, the
//! node's Ed25519 SPKI, empty attributes, Ed25519 signature over the
//! `CertificationRequestInfo`. DER is encoded by hand (lengths are
//! tiny here) and the signature comes from `relvo_crypto` — no
//! shelling out, no PEM libraries.

use relvo_crypto::CryptoError;
use relvo_crypto::ed25519::{SigningKey, VerifyingKey, sign};

use crate::proxy_dial::base64_encode;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    if content.len() < 128 {
        out.push(u8::try_from(content.len()).unwrap_or(0xff));
    } else {
        let len_bytes = (content.len() as u64).to_be_bytes();
        let first = len_bytes.iter().position(|b| *b != 0).unwrap_or(7);
        let significant = &len_bytes[first..];
        out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(0x30, &content)
}

/// OID 1.3.101.112 (Ed25519), content bytes only.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0); // zero unused bits
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

/// `SubjectPublicKeyInfo` for a raw Ed25519 public key.
fn spki(public_key: &[u8; 32]) -> Vec<u8> {
    sequence(&[tlv(0x06, OID_ED25519), bit_string(public_key)])
}

/// `CN=relvo-agent` Name: SEQ { SET { SEQ { OID 2.5.4.3, UTF8-cn } } }.
fn subject_name() -> Vec<u8> {
    let cn_oid = tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_value = tlv(0x0c, b"relvo-agent");
    let attribute = sequence(&[cn_oid, cn_value]);
    let mut set_content = Vec::new();
    set_content.extend_from_slice(&attribute);
    sequence(&[tlv(0x31, &set_content)])
}

/// Build and PEM-encode a signed PKCS#10 CSR for `key`.
pub fn mint_csr_pem(key: &SigningKey) -> Result<String, CryptoError> {
    let public: &VerifyingKey = &key.verifying_key();
    let raw = *public.as_bytes();
    let version = tlv(0x02, &[0]);
    let attributes = tlv(0xa0, &[]); // [0] IMPLICIT, zero attributes
    let info = sequence(&[version, subject_name(), spki(&raw), attributes]);
    let signature = sign(key, &info);
    let algorithm = sequence(&[tlv(0x06, OID_ED25519)]);
    let csr = sequence(&[info, algorithm, bit_string(&signature)]);
    let encoded = base64_encode(&csr);
    let mut pem = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(
            std::str::from_utf8(line).map_err(|_| CryptoError::InvalidKey("csr pem".into()))?,
        );
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE REQUEST-----\n");
    Ok(pem)
}
