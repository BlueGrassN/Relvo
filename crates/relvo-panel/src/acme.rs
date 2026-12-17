//! HTTP-01 startup provisioning. Only the dedicated challenge listener answers
//! the CA while ordering. The application socket is never used for plaintext
//! challenge traffic. Cached and newly issued leaves must cover the selected names
//! and be currently valid. Runtime scheduling belongs to the HTTPS listener.

#[path = "acme/material.rs"]
mod material;
pub use material::AcmeMaterial;
use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Extension;
use axum::extract::Path as AxumPath;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};

use crate::assets::disguised_not_found;
use crate::config::AcmeConfig;
use serde::Deserialize;

/// Fresh installed material covers all configured names and can be used
/// without starting an order (see actual X.509 renewal window).
#[must_use]
pub fn existing_material(acme: &AcmeConfig, dir: &Path) -> Option<AcmeMaterial> {
    material::existing_material(acme, dir)
}

pub(crate) fn cached_identity(
    acme: &AcmeConfig,
    dir: &Path,
) -> anyhow::Result<crate::server::tls_state::TlsIdentity> {
    Ok(material::cached_identity(acme, dir)?.1)
}

pub(crate) fn renewal_at(identity: &crate::server::tls_state::TlsIdentity) -> i64 {
    material::renewal_at(identity)
}

pub(crate) fn validate_leaf(
    leaf: &rustls::pki_types::CertificateDer<'_>,
    names: &[String],
    now: i64,
) -> anyhow::Result<(i64, i64)> {
    material::validate_leaf(leaf, names, now)
}

/// Shared HTTP-01 challenge answers: token -> key authorization.
#[derive(Debug, Default)]
pub struct ChallengeStore {
    entries: std::sync::RwLock<HashMap<String, String>>,
}

/// Shared challenge store handle (axum `Extension`).
pub type SharedChallenges = Arc<ChallengeStore>;

impl ChallengeStore {
    /// New empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish one challenge answer (solver seam).
    pub fn insert(&self, token: impl Into<String>, key_authorization: impl Into<String>) {
        if let Ok(mut entries) = self.entries.write() {
            entries.insert(token.into(), key_authorization.into());
        }
    }

    /// Look up a challenge answer.
    #[must_use]
    pub fn get(&self, token: &str) -> Option<String> {
        self.entries
            .read()
            .ok()
            .and_then(|entries| entries.get(token).cloned())
    }

    /// Take (remove and return) one challenge answer; the
    /// provisioner clears each token once its authorization is
    /// ready or abandoned, so answers do not linger in the store.
    #[must_use]
    pub fn remove(&self, token: &str) -> Option<String> {
        self.entries
            .write()
            .ok()
            .and_then(|mut entries| entries.remove(token))
    }
}

/// `GET /.well-known/acme-challenge/{token}` responder. Unknown
/// tokens get the disguised 404. The store is populated only
/// while [`provision`] runs an order (see module docs); outside
/// that window it is empty and this responder is inert.
pub async fn challenge_handler(
    Extension(store): Extension<SharedChallenges>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    // Challenge tokens are base64url-ish; reject anything exotic.
    if token.is_empty()
        || token.len() > 256
        || !token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return disguised_not_found();
    }
    match store.get(&token) {
        Some(answer) => (StatusCode::OK, answer).into_response(),
        None => disguised_not_found(),
    }
}

/// Validate ACME config and resolve the cert directory at
/// startup. Provisioning itself is [`provision`] (called from
/// `serve.rs` while the temporary challenge server is up);
/// configuration errors abort startup here.
pub fn prepare(acme: &AcmeConfig, default_cert_dir: &Path) -> anyhow::Result<PathBuf> {
    acme.validate()?;
    Ok(cert_dir_for(acme, default_cert_dir))
}

fn cert_dir_for(acme: &AcmeConfig, default_cert_dir: &Path) -> PathBuf {
    acme.cert_dir
        .clone()
        .unwrap_or_else(|| default_cert_dir.to_path_buf())
}

const ACCOUNT_CREDENTIALS_FILE: &str = "account-credentials.json";

#[cfg(unix)]
fn apply_mode(path: &Path, mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|err| anyhow::anyhow!("cannot set mode on {}: {err}", path.display()))
}

fn write_restricted(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|err| anyhow::anyhow!("cannot create {}: {err}", parent.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    let mut file = options
        .open(path)
        .map_err(|err| anyhow::anyhow!("cannot write {}: {err}", path.display()))?;
    file.write_all(bytes)
        .map_err(|err| anyhow::anyhow!("cannot write {}: {err}", path.display()))?;
    file.sync_all()
        .map_err(|err| anyhow::anyhow!("cannot sync {}: {err}", path.display()))?;
    drop(file);
    #[cfg(unix)]
    apply_mode(path, mode)?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Run a real ACME order (HTTP-01) and persist the issued
/// chain/key plus account credentials under `cert_dir`.
/// Fail-closed: every failure is an `Err` for the caller to abort
/// startup with; nothing here warns-and-continues. The caller
/// (`serve.rs`) must be answering `/.well-known/acme-challenge/`
/// from `challenges` on a reachable address for the whole call.
pub async fn provision(
    acme: &AcmeConfig,
    cert_dir: &Path,
    challenges: &SharedChallenges,
) -> anyhow::Result<AcmeMaterial> {
    Ok(provision_identity(acme, cert_dir, challenges, None)
        .await?
        .0)
}

pub(crate) async fn provision_identity(
    acme: &AcmeConfig,
    cert_dir: &Path,
    challenges: &SharedChallenges,
    renew_after: Option<i64>,
) -> anyhow::Result<(AcmeMaterial, crate::server::tls_state::TlsIdentity)> {
    acme.validate()?;
    if !acme.enabled {
        anyhow::bail!("ACME provisioning requested while acme.enabled is false");
    }
    if acme.domains.iter().any(|d| d.starts_with("*.")) {
        anyhow::bail!(
            "wildcard ACME domains require DNS-01, which this build does not solve; \
             configure explicit hostnames or terminate TLS externally"
        );
    }
    std::fs::create_dir_all(cert_dir).map_err(|err| {
        anyhow::anyhow!("cannot create ACME cert dir {}: {err}", cert_dir.display())
    })?;
    #[cfg(unix)]
    apply_mode(cert_dir, 0o700)?;
    let directory_url = acme
        .directory_url
        .clone()
        .unwrap_or_else(|| LetsEncrypt::Production.url().to_owned());
    let account = load_or_create_account(cert_dir, &directory_url, acme).await?;
    let identifiers: Vec<Identifier> = acme.domains.iter().cloned().map(Identifier::Dns).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|err| anyhow::anyhow!("ACME new-order failed: {err}"))?;
    // The CA normally acknowledges set_ready *before* its independent
    // validator fetches HTTP-01. Keep answers until the order reaches Ready,
    // including between that acknowledgment and the first polling request.
    {
        let mut answers = PendingAnswers {
            store: challenges,
            tokens: Vec::new(),
        };
        solve_http01_challenges(&mut order, challenges, &mut answers.tokens, &acme.domains).await?;
        let status = order
            .poll_ready(&RetryPolicy::default())
            .await
            .map_err(|err| anyhow::anyhow!("ACME order polling failed: {err}"))?;
        if status != OrderStatus::Ready {
            anyhow::bail!("ACME order did not become ready: {status:?}");
        }
    }
    let key_pem = relvo_crypto::Zeroizing::new(
        order
            .finalize()
            .await
            .map_err(|err| anyhow::anyhow!("ACME finalize failed: {err}"))?,
    );
    let cert_chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|err| anyhow::anyhow!("ACME certificate download failed: {err}"))?;
    let material = material::install(
        cert_dir,
        &cert_chain_pem,
        &key_pem,
        &acme.domains,
        renew_after,
    )?;
    tracing::info!(
        domains = %acme.domains.join(","),
        cert_dir = %cert_dir.display(),
        "ACME certificate provisioned"
    );
    Ok(material)
}

struct PendingAnswers<'a> {
    store: &'a SharedChallenges,
    tokens: Vec<String>,
}

impl Drop for PendingAnswers<'_> {
    fn drop(&mut self) {
        for token in &self.tokens {
            drop(self.store.remove(token));
        }
    }
}

/// Answer every pending authorization of `order` over HTTP-01:
/// publish each key authorization into `challenges` (the caller
/// serves it at `/.well-known/acme-challenge/{token}`), record the
/// token in `tokens` for later cleanup, and mark it ready.
async fn solve_http01_challenges(
    order: &mut instant_acme::Order,
    challenges: &SharedChallenges,
    tokens: &mut Vec<String>,
    names: &[String],
) -> anyhow::Result<()> {
    let mut expected: std::collections::HashSet<&str> = names.iter().map(String::as_str).collect();
    let mut authorizations = order.authorizations();
    while let Some(next) = authorizations.next().await {
        let mut authz = next.map_err(|err| anyhow::anyhow!("ACME authorization failed: {err}"))?;
        let name = authz.identifier().to_string().to_ascii_lowercase();
        if !expected.remove(name.as_str()) {
            anyhow::bail!("ACME server returned an unexpected authorization identifier");
        }
        match authz.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            other => {
                anyhow::bail!("ACME authorization not pending: {other:?}");
            }
        }
        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .ok_or_else(|| anyhow::anyhow!("ACME server offered no HTTP-01 challenge"))?;
        let token = challenge.token.clone();
        if token.is_empty() {
            anyhow::bail!("ACME HTTP-01 challenge without a token");
        }
        challenges.insert(
            token.clone(),
            challenge.key_authorization().as_str().to_owned(),
        );
        tokens.push(token);
        challenge
            .set_ready()
            .await
            .map_err(|err| anyhow::anyhow!("ACME challenge ready failed: {err}"))?;
    }
    if !expected.is_empty() {
        anyhow::bail!("ACME order omitted a requested authorization identifier");
    }
    Ok(())
}

#[derive(Deserialize)]
struct AccountDirectory {
    directory: Option<String>,
}

/// A private/staging account must never silently switch issuer (including when
/// a currently fresh cache would otherwise postpone the next new order).
pub(crate) fn check_directory(acme: &AcmeConfig, cert_dir: &Path) -> anyhow::Result<()> {
    let path = cert_dir.join(ACCOUNT_CREDENTIALS_FILE);
    if !path.try_exists()? {
        return Ok(());
    }
    let text = relvo_crypto::Zeroizing::new(crate::server::read_bounded_text(&path)?);
    let identity: AccountDirectory = serde_json::from_str(&text)?;
    let configured = acme
        .directory_url
        .as_deref()
        .unwrap_or_else(|| LetsEncrypt::Production.url());
    if identity.directory.as_deref() != Some(configured) {
        anyhow::bail!(
            "persisted ACME account belongs to a different directory; use a separate cert_dir for the new issuer"
        );
    }
    Ok(())
}

/// Restore the persisted account credentials when present, else
/// create a fresh account and persist its credentials (0600).
/// A restored account is pinned to its originally configured directory.
async fn load_or_create_account(
    cert_dir: &Path,
    directory_url: &str,
    acme: &AcmeConfig,
) -> anyhow::Result<Account> {
    let builder = match &acme.directory_ca_cert {
        Some(path) => Account::builder_with_root(path)?,
        None => Account::builder()?,
    };
    let cred_path = cert_dir.join(ACCOUNT_CREDENTIALS_FILE);
    if cred_path.exists() {
        let text = relvo_crypto::Zeroizing::new(
            crate::server::read_bounded_text(&cred_path).map_err(|err| {
                anyhow::anyhow!(
                    "cannot read ACME account credentials {}: {err}",
                    cred_path.display()
                )
            })?,
        );
        let credentials: AccountCredentials = serde_json::from_str(&text).map_err(|err| {
            anyhow::anyhow!(
                "corrupt ACME account credentials {}: {err}",
                cred_path.display()
            )
        })?;
        check_directory(acme, cert_dir)?;
        return builder
            .from_credentials(credentials)
            .await
            .map_err(|err| anyhow::anyhow!("ACME account restore failed: {err}"));
    }
    let contact = acme.email.as_ref().map(|email| format!("mailto:{email}"));
    let contacts: Vec<&str> = contact.as_deref().into_iter().collect();
    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url.to_owned(),
            None,
        )
        .await
        .map_err(|err| anyhow::anyhow!("ACME account creation failed: {err}"))?;
    let text = relvo_crypto::Zeroizing::new(
        serde_json::to_string(&credentials)
            .map_err(|err| anyhow::anyhow!("cannot encode ACME account credentials: {err}"))?,
    );
    write_restricted(&cred_path, text.as_bytes(), 0o600)?;
    Ok(account)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_store_round_trips() {
        let store = ChallengeStore::new();
        assert!(store.get("tok").is_none());
        store.insert("tok", "answer");
        assert_eq!(store.get("tok").expect("present"), "answer");
    }

    #[test]
    fn challenge_store_remove_takes_answer() {
        let store = ChallengeStore::new();
        store.insert("tok", "answer");
        assert_eq!(store.remove("tok").expect("present"), "answer");
        assert!(store.get("tok").is_none());
        assert!(store.remove("tok").is_none());
    }

    #[test]
    fn prepare_defaults_cert_dir_and_rejects_bad_config() {
        let fallback = PathBuf::from("/tmp/acme-certs");
        assert_eq!(
            prepare(&AcmeConfig::default(), &fallback).expect("prepare"),
            fallback
        );
        let invalid = AcmeConfig {
            enabled: true,
            domains: vec!["*.invalid.test".to_owned()],
            ..AcmeConfig::default()
        };
        assert!(prepare(&invalid, &fallback).is_err());
    }
}
