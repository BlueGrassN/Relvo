//! One-time enrollment tokens: issue (hash at rest) and atomic
//! consume. This is the *service* boundary for enrollment; the
//! agent-facing `POST /enroll` HTTP route (CSR verification + 30-day
//! certificate issuance) is owned by the CA/assembly cards. The CA
//! layer calls [`NodeService::consume_enroll_token`] after it has
//! validated the CSR, or before — the consume is the replay gate.
//!
//! Token mechanics: 32 random bytes (two `Uuid::new_v4()` values,
//! at least 128 bits of entropy) hex-encoded. Only
//! `hex(SHA-256("relvo-enroll-token-v1:" || token))` is persisted
//! (migration `m0012_enroll_token`). TTL is server-enforced: a
//! client `ttl_secs` is clamped to at most 900s (never extended);
//! `ttl_secs = 0` is rejected. Issuing a token for a node revokes
//! its still-unconsumed tokens in the same transaction. Consume is a
//! compare-and-set update (`consumed_at IS NULL` in the `WHERE`), so
//! exactly one caller wins; unknown, expired and already-consumed
//! tokens all return the same generic `Unauthorized` error.

use chrono::{DateTime, Duration, Utc};
use relvo_crypto::Zeroizing;
use sea_orm::prelude::Expr;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set, TransactionTrait};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::NodeService;
use super::validate::validation_failed;
use crate::dto::{EnrollTokenCreateRequest, EnrollTokenResponse, SecretString};
use crate::entity::enroll_token;
use crate::error::ApiError;
use crate::services::auth::sha256::{hex_encode, random_token_hex};

/// Pinned enrollment-token lifetime (protocol.md §4).
pub const ENROLL_TOKEN_TTL_SECS: i64 = 900;
const TOKEN_HASH_DOMAIN: &str = "relvo-enroll-token-v1:";

/// Domain-separated SHA-256 of a plaintext enroll token, hex-encoded.
#[must_use]
pub fn hash_enroll_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(TOKEN_HASH_DOMAIN.as_bytes());
    hasher.update(token.as_bytes());
    hex_encode(&hasher.finalize())
}

fn invalid_token() -> ApiError {
    ApiError::unauthorized("invalid or expired enroll token")
}

/// Prompt for the one-time token separately. The command still includes
/// the private panel base path, so never log it.
/// Verify the downloaded installer before executing it.
fn install_command(panel_domain: &str, secret_base_path: &str) -> String {
    let domain = panel_domain.trim().trim_end_matches('/');
    if domain.is_empty() {
        return "# panel_domain is not configured: configure the panel and re-issue the enroll token".into();
    }
    // Only a plain authority and literal safe mount segments can enter the
    // shell/TOML. Never turn credentials or query parameters into a command.
    let secret = secret_base_path.trim_end_matches('/');
    let valid_host = domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        && reqwest::Url::parse(&format!("https://{domain}")).is_ok_and(|u| u.has_host());
    let valid_path = secret.is_empty()
        || (secret.starts_with('/')
            && secret[1..].split('/').all(|s| {
                !s.is_empty()
                    && s != "."
                    && s != ".."
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            }));
    if !valid_host || !valid_path {
        return "# invalid panel_domain or secret_base_path: correct the panel configuration before enrolling".into();
    }
    let digest = Sha256::digest(include_bytes!("../../../../../deploy/install.sh"));
    include_str!("join-command.sh")
        .replace("__SHA256__", &hex_encode(&digest))
        .replace("__BASE__", &format!("https://{domain}{secret}"))
        .trim_end()
        .to_owned()
}

/// Only an explicit operator-configured HTTPS base (never the request Host or
/// any Forwarded header). Reuse the authority and literal path allowlists.
fn install_command_for_base(base: &str) -> String {
    let Some(tail) = base.strip_prefix("https://") else {
        return "# configure an HTTPS public_base_url before using the install command".into();
    };
    let (authority, path) = tail.split_once('/').unwrap_or((tail, ""));
    install_command(authority, &format!("/{path}"))
}

impl NodeService {
    /// Issue a one-time enroll token for an existing node. The
    /// returned token/install command are shown exactly once; only
    /// the hash is stored.
    pub async fn issue_enroll_token(
        &self,
        node_id: Uuid,
        req: &EnrollTokenCreateRequest,
    ) -> Result<EnrollTokenResponse, ApiError> {
        self.issue_enroll_token_at(node_id, req, None).await
    }

    /// Production HTTP router supplies the configured public base, which
    /// may include a reverse-proxy mount path or nonstandard HTTPS port.
    pub(crate) async fn issue_enroll_token_at(
        &self,
        node_id: Uuid,
        req: &EnrollTokenCreateRequest,
        public_base: Option<&str>,
    ) -> Result<EnrollTokenResponse, ApiError> {
        let txn = crate::services::quota::begin_immediate(&self.db).await?;
        let response = self
            .issue_enroll_token_in(&txn, node_id, req, public_base)
            .await?;
        txn.commit().await?;
        Ok(response)
    }

    /// Replace the node's unconsumed tokens inside the caller's transaction.
    pub async fn issue_enroll_token_in(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        node_id: Uuid,
        req: &EnrollTokenCreateRequest,
        public_base: Option<&str>,
    ) -> Result<EnrollTokenResponse, ApiError> {
        let ttl_secs = match req.ttl_secs {
            Some(0) => {
                return Err(validation_failed(
                    "ttl_secs",
                    "ttl_secs must be at least 1 second",
                ));
            }
            Some(requested) => i64::from(requested).min(ENROLL_TOKEN_TTL_SECS),
            None => ENROLL_TOKEN_TTL_SECS,
        };
        let now: DateTime<Utc> = Utc::now();
        let expires_at = now + Duration::seconds(ttl_secs);
        let token = Zeroizing::new(random_token_hex());
        let token_hash = hash_enroll_token(token.as_str());
        let command = match public_base {
            Some(base) => install_command_for_base(base),
            None => install_command(&self.panel_domain, &self.secret_base_path),
        };

        let node = super::managed::lock_node(txn, node_id).await?;
        let listener = super::managed::listener(&node.tunnel_endpoint)?.unwrap_or_default();
        let command = command.replace("{{TLS_LISTEN}}", &listener);
        enroll_token::Entity::delete_many()
            .filter(enroll_token::Column::NodeId.eq(node_id))
            .filter(enroll_token::Column::ConsumedAt.is_null())
            .exec(txn)
            .await?;
        enroll_token::ActiveModel {
            id: Set(Uuid::new_v4()),
            node_id: Set(node_id),
            token_hash: Set(token_hash),
            expires_at: Set(expires_at),
            consumed_at: Set(None),
            created_at: Set(now),
        }
        .insert(txn)
        .await?;

        Ok(EnrollTokenResponse {
            token: SecretString::from(token),
            expires_at,
            install_command: SecretString::new(command),
        })
    }

    /// Atomically consume a plaintext enroll token (one-time use).
    /// Returns the bound node id. Unknown, expired and replayed
    /// tokens all fail with the same generic `Unauthorized` error,
    /// and an expired token is never consumed successfully.
    pub async fn consume_enroll_token(&self, token: &str) -> Result<Uuid, ApiError> {
        self.consume_enroll_token_at(token, Utc::now()).await
    }

    /// [`Self::consume_enroll_token`] at an explicit instant (clock
    /// seam for tests / callers with a trusted time source). Expiry
    /// is enforced atomically inside the consume CAS
    /// (`expires_at > now` in the `WHERE`), not by the pre-read: a
    /// token that expires between the read and the update still
    /// cannot be consumed, and exactly one concurrent caller wins.
    pub async fn consume_enroll_token_at(
        &self,
        token: &str,
        now: DateTime<Utc>,
    ) -> Result<Uuid, ApiError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(invalid_token());
        }
        let token_hash = hash_enroll_token(token);
        let row = enroll_token::Entity::find()
            .filter(enroll_token::Column::TokenHash.eq(token_hash))
            .one(&self.db)
            .await?
            .ok_or_else(invalid_token)?;
        if row.consumed_at.is_some() {
            return Err(invalid_token());
        }
        let txn = self.db.begin().await?;
        let result = enroll_token::Entity::update_many()
            .col_expr(enroll_token::Column::ConsumedAt, Expr::val(now))
            .filter(enroll_token::Column::Id.eq(row.id))
            .filter(enroll_token::Column::ConsumedAt.is_null())
            .filter(enroll_token::Column::ExpiresAt.gt(now))
            .exec(&txn)
            .await?;
        if result.rows_affected != 1 {
            return Err(invalid_token());
        }
        txn.commit().await?;
        Ok(row.node_id)
    }
}

#[cfg(test)]
mod tests {
    use super::{install_command, install_command_for_base};

    #[test]
    fn configured_public_base_keeps_its_port_and_reverse_proxy_mount() {
        let cmd = install_command_for_base("https://front.example:7443/outer/secret/");
        assert!(cmd.contains("base='https://front.example:7443/outer/secret'"));
        assert!(
            install_command_for_base("http://localhost/secret").starts_with("# configure an HTTPS")
        );
        assert!(
            install_command_for_base("https://front.example/secret?query").starts_with("# invalid")
        );
    }

    #[test]
    fn command_pins_the_installer_and_passes_credentials_on_stdin() {
        let cmd = install_command("panel.example.com:7443", "/s3cret");
        assert!(cmd.contains("base='https://panel.example.com:7443/s3cret'"));
        assert!(cmd.contains("sha256sum -c") && cmd.contains("--token-stdin"));
        assert!(cmd.contains("--header @-") && !cmd.contains("| sh -s"));
        assert!(!cmd.contains("__SHA256__") && !cmd.contains("--enroll-token"));
        assert!(
            install_command("panel.example.com/", "/").contains("base='https://panel.example.com'")
        );
        assert!(install_command("", "/").starts_with("# panel_domain is not configured"));
        assert!(install_command("panel.example.com?info", "/").starts_with("# invalid"));
        assert!(install_command("panel.example.com", "/not a path").starts_with("# invalid"));
    }
}
