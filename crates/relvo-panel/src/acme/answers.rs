//! A live answer is scoped to a single ACME order. Neither token material
//! nor ephemeral TLS keys are persisted, and cancellation drops both kinds.
use super::SharedChallenges;
use crate::config::{AcmeChallenge, AcmeConfig};
use instant_acme::{AuthorizationStatus, ChallengeType};
use rcgen::PublicKeyData;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::sync::Arc;

pub(crate) const PROTOCOL: &[u8] = b"acme-tls/1";

fn make_challenge(name: &str, digest: &[u8]) -> anyhow::Result<Arc<ServerConfig>> {
    anyhow::ensure!(digest.len() == 32, "invalid ACME authorization digest");
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()])?;
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest));
    let leaf = params.self_signed(&key)?;
    // acmeIdentifier is intentionally critical and not valid in ordinary
    // HTTPS server certificates. Restrict the ephemeral identity to its own
    // resolver and verify the signing key's SPKI against the generated pair.
    let builder = ServerConfig::builder();
    let signer = builder
        .crypto_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(key.serialize_der()).into())?;
    anyhow::ensure!(
        signer
            .public_key()
            .is_some_and(|actual| actual.as_ref() == key.subject_public_key_info().as_slice()),
        "ACME challenge key mismatch"
    );
    let issued = CertifiedKey::new(vec![leaf.der().clone()], signer);
    let mut config = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(issued)));
    config.alpn_protocols = vec![PROTOCOL.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

pub(super) struct PendingAnswers<'a> {
    store: &'a SharedChallenges,
    tokens: Vec<String>,
    names: Vec<String>,
}

impl Drop for PendingAnswers<'_> {
    fn drop(&mut self) {
        for token in &self.tokens {
            drop(self.store.remove(token));
        }
        let mut tls = self
            .store
            .tls
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for name in &self.names {
            tls.remove(name);
        }
    }
}

impl<'a> PendingAnswers<'a> {
    pub(super) fn new(store: &'a SharedChallenges) -> Self {
        Self {
            store,
            tokens: Vec::new(),
            names: Vec::new(),
        }
    }

    pub(super) async fn publish(
        &mut self,
        order: &mut instant_acme::Order,
        acme: &AcmeConfig,
    ) -> anyhow::Result<()> {
        let mut expected: std::collections::HashSet<&str> =
            acme.domains.iter().map(String::as_str).collect();
        let mut authorizations = order.authorizations();
        while let Some(next) = authorizations.next().await {
            let mut authz =
                next.map_err(|err| anyhow::anyhow!("ACME authorization failed: {err}"))?;
            let name = authz.identifier().to_string().to_ascii_lowercase();
            anyhow::ensure!(
                expected.remove(name.as_str()),
                "ACME server returned an unexpected authorization identifier"
            );
            match authz.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                other => anyhow::bail!("ACME authorization not pending: {other:?}"),
            }
            let kind = match acme.challenge {
                AcmeChallenge::Http01 => ChallengeType::Http01,
                AcmeChallenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
            };
            let mut challenge = authz.challenge(kind).ok_or_else(|| {
                anyhow::anyhow!("ACME server did not offer the configured challenge")
            })?;
            let token = challenge.token.clone();
            anyhow::ensure!(
                !token.is_empty()
                    && token.len() <= 512
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                "invalid ACME challenge token"
            );
            let authorization = challenge.key_authorization();
            match acme.challenge {
                AcmeChallenge::Http01 => {
                    self.store
                        .insert(token.clone(), authorization.as_str().to_owned());
                    self.tokens.push(token);
                }
                AcmeChallenge::TlsAlpn01 => {
                    let identity = make_challenge(&name, authorization.digest().as_ref())?;
                    let mut tls = self
                        .store
                        .tls
                        .write()
                        .map_err(|_| anyhow::anyhow!("ACME store unavailable"))?;
                    anyhow::ensure!(!tls.contains_key(&name), "another ACME order is pending");
                    tls.insert(name.clone(), identity);
                    self.names.push(name);
                }
            }
            challenge
                .set_ready()
                .await
                .map_err(|err| anyhow::anyhow!("ACME challenge ready failed: {err}"))?;
        }
        anyhow::ensure!(
            expected.is_empty(),
            "ACME order omitted a requested authorization identifier"
        );
        Ok(())
    }
}
