//! The private control endpoint has its own server-only identity. It never
//! borrows a node UUID, the panel signing key, or an ACME credential.

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use rcgen::{ExtendedKeyUsagePurpose, PublicKeyData, SanType};
use ring::hkdf;
use rustls::pki_types::ServerName;
use zeroize::Zeroizing;

use super::{NodeCertificate, NodePublicKey, RootCa, certificate_params, tls};
use crate::ed25519::{SigningKey, VerifyingKey};
use crate::{CryptoError, parse_certificate, provisioned};

impl RootCa {
    /// Identify the direct issuer of an already mTLS-verified control leaf.
    /// Successive roots can have identical names. Check the signature so that
    /// an open connection can be retired with its actual issuing key.
    /// This alone does not verify the chain, validity, usage or revocation.
    pub fn signed_control_leaf(&self, der: &[u8]) -> Result<bool, CryptoError> {
        let leaf = parse_certificate(der)?;
        let root = parse_certificate(self.certificate.as_ref())?;
        if leaf.issuer() != root.subject() {
            return Ok(false);
        }
        let issuer = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            self.issuer.key().der_bytes(),
        );
        Ok(issuer
            .verify(leaf.tbs_certificate.as_ref(), &leaf.signature_value.data)
            .is_ok())
    }

    /// Derive a dedicated stable SPKI per cluster epoch and canonical host.
    /// Renewal and ordinary process restarts do not invalidate configured pins.
    pub fn issue_control_server(
        &self,
        master: &[u8; 32],
        epoch: &str,
        host: &str,
        now: DateTime<Utc>,
    ) -> Result<NodeCertificate, CryptoError> {
        self.issue_control_server_during_move(master, epoch, host, None, now)
    }

    /// During an address-only move both names reach the same listener. Keep
    /// the previous name valid for a bounded window so disconnected nodes
    /// can authenticate, receive a signed update, and switch to the new name.
    pub fn issue_control_server_during_move(
        &self,
        master: &[u8; 32],
        epoch: &str,
        host: &str,
        previous_host: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NodeCertificate, CryptoError> {
        if epoch.is_empty() {
            return Err(tls("invalid control server identity"));
        }
        let mut names = vec![control_san(host)?];
        if let Some(previous) = previous_host.filter(|name| *name != host) {
            names.push(control_san(previous)?);
        }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"relvo-private-control-tls-v1");
        let mut seed = Zeroizing::new([0_u8; 32]);
        salt.extract(master)
            .expand(
                &[epoch.as_bytes(), b"\0", host.as_bytes()],
                hkdf::HKDF_SHA256,
            )
            .and_then(|material| material.fill(&mut *seed))
            .map_err(|_| tls("cannot derive control TLS identity"))?;
        let signing = SigningKey::from_bytes(&seed);
        let mut params = certificate_params("Relvo Control", now, Duration::days(30), false)?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.subject_alt_names = names;
        params.use_authority_key_identifier_extension = true;
        let leaf = params
            .signed_by(&NodePublicKey(&signing.verifying_key()), &self.issuer)
            .map_err(tls)?;
        Ok(NodeCertificate {
            certificate: leaf.into(),
            private_key: Zeroizing::new(signing.to_pkcs8_der().map_err(tls)?.as_bytes().to_vec()),
        })
    }
}

fn control_san(host: &str) -> Result<SanType, CryptoError> {
    if host
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".node.relvo.internal")
    {
        return Err(tls("invalid control server identity"));
    }
    match ServerName::try_from(host).map_err(tls)? {
        ServerName::DnsName(name) => Ok(SanType::DnsName(name.as_ref().try_into().map_err(tls)?)),
        ServerName::IpAddress(ip) => Ok(SanType::IpAddress(ip.into())),
        _ => Err(tls("unsupported control server name")),
    }
}

/// Bind a verified TLS leaf to both the challenged UUID and current enrollment
/// key. A SAN alias or a valid certificate for a previous enrollment cannot do so.
pub fn verify_control_node(
    der: &[u8],
    node: [u8; 16],
    key: &VerifyingKey,
) -> Result<(), CryptoError> {
    provisioned::verify_assigned_node_der(der, node)?;
    if parse_certificate(der)?.public_key().raw != NodePublicKey(key).subject_public_key_info() {
        return Err(tls("control peer key differs from enrollment"));
    }
    Ok(())
}
