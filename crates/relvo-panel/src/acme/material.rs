//! Only the actual leaf establishes SANs and validity. A legacy or forged
//! cert-meta.json cannot make an expired or unrelated certificate reusable.
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rustls::pki_types::{CertificateDer, ServerName};

use crate::{config::AcmeConfig, server};

const BUNDLE: &str = "issued.pem";
const MAX_RENEW_WINDOW: i64 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeMaterial {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Reject unrelated, expired and not-yet-valid material both before promoting a
/// new pair and on a later process startup. The CA transport authenticates new
/// orders; local certificate caches and manual PEMs are operator-trusted files.
pub(crate) fn validate_leaf(
    leaf: &CertificateDer<'_>,
    names: &[String],
    now: i64,
) -> anyhow::Result<(i64, i64)> {
    let (start, end) = relvo_crypto::ca::certificate_validity_unix(leaf)?;
    if now < start || now >= end {
        anyhow::bail!("TLS certificate is outside its actual X.509 validity window");
    }
    let parsed = rustls::server::ParsedCertificate::try_from(leaf)?;
    for name in names {
        let name = ServerName::try_from(name.as_str())?;
        rustls::client::verify_server_name(&parsed, &name).map_err(|_| {
            anyhow::anyhow!("TLS certificate SAN does not cover a configured panel hostname")
        })?;
    }
    Ok((start, end))
}

fn paths(dir: &Path) -> AcmeMaterial {
    let bundle = dir.join(BUNDLE);
    AcmeMaterial {
        cert_path: bundle.clone(),
        key_path: bundle,
    }
}

pub(crate) fn renewal_at(identity: &server::tls_state::TlsIdentity) -> i64 {
    identity.not_after - ((identity.not_after - identity.not_before) / 3).min(MAX_RENEW_WINDOW)
}

pub(crate) fn cached_identity(
    acme: &AcmeConfig,
    dir: &Path,
) -> anyhow::Result<(AcmeMaterial, server::tls_state::TlsIdentity)> {
    if !acme.enabled || acme.domains.is_empty() {
        anyhow::bail!("ACME is disabled or has no domain");
    }
    let m = paths(dir);
    let identity = server::tls_server_identity(&m.cert_path, &m.key_path, &acme.domains)?;
    Ok((m, identity))
}

/// Fresh enough to reuse without an order. Short-lived certificates should not
/// be constantly reissued merely because their full lifetime is below 30 days.
#[must_use]
pub fn existing_material(acme: &AcmeConfig, dir: &Path) -> Option<AcmeMaterial> {
    let (material, identity) = cached_identity(acme, dir).ok()?;
    (chrono::Utc::now().timestamp() < renewal_at(&identity)).then_some(material)
}

/// A single private bundle is promoted by rename only after name, validity and
/// key-pair validation. A failed renewal cannot truncate the working material.
pub(super) fn install(
    dir: &Path,
    chain: &str,
    key: &str,
    names: &[String],
    renew_after: Option<i64>,
) -> anyhow::Result<(AcmeMaterial, server::tls_state::TlsIdentity)> {
    let staged = dir.join(format!(".issue-{}.tmp", uuid::Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&staged)?;
    let dest = dir.join(BUNDLE);
    let result = (|| -> anyhow::Result<server::tls_state::TlsIdentity> {
        file.write_all(chain.as_bytes())?;
        file.write_all(b"\n")?;
        file.write_all(key.as_bytes())?;
        file.sync_all()?;
        let identity = server::tls_server_identity(&staged, &staged, names)?;
        if renew_after.is_some_and(|expiry| identity.not_after <= expiry) {
            anyhow::bail!("ACME renewal did not extend certificate validity");
        }
        std::fs::rename(&staged, &dest)?;
        File::open(dir)?.sync_all()?;
        Ok(identity)
    })();
    if result.is_err()
        && staged.exists()
        && let Err(err) = std::fs::remove_file(&staged)
    {
        tracing::warn!(%err, "unable to remove staged ACME material");
    }
    Ok((
        AcmeMaterial {
            cert_path: dest.clone(),
            key_path: dest,
        },
        result?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use relvo_crypto::{ca::RootCa, ed25519};

    #[test]
    fn failed_leaf_validation_does_not_promote_or_truncate_a_working_pair() {
        #[expect(deprecated, reason = "Relvo selects the ring provider")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("relvo-acme-atomic-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).expect("private temporary directory");
        let now = Utc::now();
        let ca = RootCa::generate("operator test CA", now - Duration::days(60)).expect("CA");
        let key = ed25519::generate_keypair().expect("key");
        let pem_key = ed25519::private_key_to_pem(&key).expect("PEM");
        let names = ["panel.example.test".to_owned()];
        let original = ca
            .issue_node_for_key(
                [7; 16],
                &[&names[0]],
                &[],
                now - Duration::days(1),
                &key.verifying_key(),
            )
            .expect("valid matching certificate");
        let (pair, before) = install(&dir, &original.pem(), &pem_key, &names, None)
            .expect("install original certificate");
        let installed = std::fs::read(&pair.cert_path).expect("read installed bundle");
        for (host, age) in [("other.example.test", 0), (names[0].as_str(), 5)] {
            let candidate = ca
                .issue_node_for_key(
                    [8; 16],
                    &[host],
                    &[],
                    now - Duration::days(age),
                    &key.verifying_key(),
                )
                .expect("build candidate");
            assert!(
                install(
                    &dir,
                    &candidate.pem(),
                    &pem_key,
                    &names,
                    Some(before.not_after)
                )
                .is_err()
            );
            assert!(
                std::fs::read(&pair.cert_path).expect("read retained bundle") == installed,
                "failed renewal changed the installed ACME bundle"
            );
        }
        let files = std::fs::read_dir(&dir).expect("ls").count();
        assert_eq!(files, 1, "failed staged pairs must be removed");
        let after = server::tls_server_identity(&pair.cert_path, &pair.key_path, &names)
            .expect("read original material");
        assert_eq!(
            (after.not_before, after.not_after),
            (before.not_before, before.not_after)
        );
        std::fs::remove_dir_all(&dir).expect("cleanup ephemeral key");
    }
}
