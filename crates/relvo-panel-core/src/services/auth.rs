//! Authentication service: Argon2id login, cookie sessions,
//! DB-backed brute-force protection and first-run admin bootstrap.
//!
//! Login failures are indistinguishable (same `401 UNAUTHORIZED`
//! envelope for unknown email vs. wrong password) and
//! timing-equalized with a dummy PHC verification when the account
//! does not exist. Password material is `Zeroizing` end-to-end and
//! never logged; audit lines carry user id / peer IP / outcome only.

mod credentials;
pub mod limiter;
mod password;
pub mod policy;
pub mod session;
pub mod sha256;

pub use limiter::LoginLimiter;
pub use policy::{
    AUTH_METHOD_COOKIE, CommunityExternalAuthenticator, ROLE_SUPER_ADMIN, ROLE_USER,
    SCOPE_DIAG_RUN, SCOPE_SPEEDTEST_RUN, WebSessionAuthorizer, require_scope, scopes_for_role,
};
pub use session::SessionStore;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait,
    IsolationLevel, QueryFilter, QuerySelect, Set, SqliteTransactionMode, Statement,
    TransactionOptions, TransactionTrait,
};
use uuid::Uuid;

use crate::entity::{user, workspace, workspace_member};
use crate::error::ApiError;
use crate::traits::AuthSubject;

fn bootstrap_completed() -> ApiError {
    ApiError::new(
        crate::error::ErrorCode::Conflict,
        "Bootstrap already completed",
    )
}

async fn has_accounts(db: &impl ConnectionTrait) -> Result<bool, ApiError> {
    Ok(user::Entity::find()
        .select_only()
        .column(user::Column::Id)
        .into_tuple::<Uuid>()
        .one(db)
        .await?
        .is_some())
}

/// Successful login outcome; tokens are single-use wire secrets.
pub struct LoginOutcome {
    pub subject: AuthSubject,
    pub session: session::CreatedSession,
}

/// One-time result of first-run bootstrap. The random-password
/// variant returns the secret **once** for the binary to print.
/// The service never logs it.
pub enum BootstrapOutcome {
    /// Admin created; caller-supplied init token is the password
    /// (operator already knows it; never returned).
    CreatedFromInitToken,
    /// Admin created with a generated strong password, returned once.
    CreatedWithRandomPassword(relvo_crypto::Zeroizing<String>),
}

/// A trusted embedding can require additional proof or select a narrower
/// workspace before session issuance. Called inside the issuance transaction,
/// after verifying the current account. Never perform network I/O here.
#[async_trait::async_trait]
pub trait LoginPolicy: Send + Sync {
    async fn check(
        &self,
        tx: &sea_orm::DatabaseTransaction,
        subject: &mut AuthSubject,
        account: &user::Model,
        client_ip: IpAddr,
    ) -> Result<(), ApiError>;
}

pub struct AuthService {
    policy: Option<Arc<dyn LoginPolicy>>,
    db: DatabaseConnection,
    sessions: Arc<SessionStore>,
    limiter: Arc<LoginLimiter>,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("has_login_policy", &self.policy.is_some())
            .field("db", &"[REDACTED]")
            .field("sessions", &self.sessions)
            .field("limiter", &self.limiter)
            .finish()
    }
}

impl AuthService {
    #[must_use]
    pub fn new(
        db: DatabaseConnection,
        sessions: Arc<SessionStore>,
        limiter: Arc<LoginLimiter>,
    ) -> Arc<Self> {
        Arc::new(Self {
            policy: None,
            db,
            sessions,
            limiter,
        })
    }

    /// Build from the `AppState` fields supplied by the binary.
    pub fn from_state(state: &crate::state::AppState) -> Result<Arc<Self>, ApiError> {
        let sessions = state
            .session_store
            .clone()
            .ok_or_else(|| ApiError::internal("session store not configured"))?;
        let limiter = state
            .login_limiter
            .clone()
            .ok_or_else(|| ApiError::internal("login limiter not configured"))?;
        Ok(Arc::new(Self {
            db: state.db.clone(),
            sessions,
            limiter,
            policy: state.login_policy.clone(),
        }))
    }

    #[must_use]
    pub fn sessions(&self) -> &Arc<SessionStore> {
        &self.sessions
    }

    /// Argon2id login. `presented_token` (the pre-login session
    /// cookie, if any) is destroyed on success before the fresh
    /// session is minted (fixation defense).
    pub async fn login(
        &self,
        email: &str,
        password: &[u8],
        client_ip: IpAddr,
        presented_token: Option<&str>,
    ) -> Result<LoginOutcome, ApiError> {
        let account = self
            .verify_credentials(email, password, client_ip, None)
            .await?;
        self.finish_login(&account, client_ip, presented_token, self.policy.as_deref())
            .await
    }

    /// Complete an authenticated login using the current account snapshot.
    /// Embeddings must verify their proof before calling this method, or in
    /// the supplied transaction policy.
    pub async fn finish_login(
        &self,
        account: &user::Model,
        client_ip: IpAddr,
        presented_token: Option<&str>,
        policy: Option<&dyn LoginPolicy>,
    ) -> Result<LoginOutcome, ApiError> {
        let tenant_id = self.first_workspace_id(account.id).await?;
        let mut subject = AuthSubject {
            user_id: account.id,
            role: account.role.clone(),
            tenant_id,
            scopes: scopes_for_role(&account.role),
            auth_method: AUTH_METHOD_COOKIE.to_owned(),
        };
        let created = self
            .sessions
            .create_for_login(
                &mut subject,
                &account.password_hash,
                client_ip,
                presented_token,
                policy,
            )
            .await?;
        tracing::info!(user_id = %subject.user_id, client_ip = %client_ip, outcome = "login_succeeded", "login succeeded");
        Ok(LoginOutcome {
            subject,
            session: created,
        })
    }

    /// Destroy the presented session (idempotent).
    pub async fn logout(&self, token: &str) -> Result<(), ApiError> {
        self.sessions.revoke(token).await
    }

    /// Force-kick every session of a user.
    pub async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, ApiError> {
        self.sessions.revoke_all_for_user(user_id).await
    }

    async fn first_workspace_id(&self, user_id: Uuid) -> Result<Option<Uuid>, ApiError> {
        let member = workspace_member::Entity::find()
            .filter(workspace_member::Column::UserId.eq(user_id))
            .one(&self.db)
            .await?;
        Ok(member.map(|m| m.workspace_id))
    }

    /// First-run bootstrap: create the sole `super_admin` when the
    /// `user` table is empty. With `init_token`, its Argon2id hash
    /// becomes the admin password (CLI init-token flow; token itself
    /// never returned/logged). Without, a strong random password is
    /// generated and returned once. A second call fails `409`.
    pub async fn bootstrap_admin_if_empty(
        &self,
        admin_email: &str,
        init_token: Option<&relvo_crypto::Zeroizing<String>>,
    ) -> Result<BootstrapOutcome, ApiError> {
        let email_norm = limiter::normalize_email(admin_email);
        if email_norm.is_empty() || !email_norm.contains('@') {
            return Err(ApiError::bad_request("Invalid admin email"));
        }
        // Existing installations need neither a password hash nor a write lock.
        // The transaction rechecks under the backend's lock before inserting.
        if has_accounts(&self.db).await? {
            return Err(bootstrap_completed());
        }
        // Keep CPU-intensive hashing outside the bootstrap transaction.
        let (password_hash, outcome) = if let Some(token) = init_token {
            if token.len() < 32 {
                return Err(ApiError::bad_request(
                    "Init token must be at least 32 characters",
                ));
            }
            let hash = relvo_crypto::password::hash_password(token.as_bytes())
                .map_err(|_| ApiError::internal("password hashing failed"))?;
            (hash, BootstrapOutcome::CreatedFromInitToken)
        } else {
            let generated = relvo_crypto::Zeroizing::new(generate_strong_password());
            let hash = relvo_crypto::password::hash_password(generated.as_bytes())
                .map_err(|_| ApiError::internal("password hashing failed"))?;
            (hash, BootstrapOutcome::CreatedWithRandomPassword(generated))
        };
        // Serialize the empty-table check with concurrent bootstraps and
        // normal account creation. A WHERE NOT EXISTS test alone does not
        // close this race on PostgreSQL under READ COMMITTED.
        let backend = self.db.get_database_backend();
        let options = match backend {
            DbBackend::Sqlite => TransactionOptions {
                sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
                ..Default::default()
            },
            DbBackend::Postgres => TransactionOptions {
                isolation_level: Some(IsolationLevel::ReadCommitted),
                ..Default::default()
            },
            _ => return Err(ApiError::internal("unsupported bootstrap database backend")),
        };
        let txn = self.db.begin_with_options(options).await?;
        if backend == DbBackend::Postgres {
            // Conflicts with INSERT's ROW EXCLUSIVE and with other bootstraps;
            // unlike ACCESS EXCLUSIVE, ordinary readers stay unblocked.
            txn.execute_raw(Statement::from_string(
                backend,
                r#"LOCK TABLE "user" IN SHARE ROW EXCLUSIVE MODE"#,
            ))
            .await?;
        }
        if has_accounts(&txn).await? {
            txn.rollback().await?;
            return Err(bootstrap_completed());
        }
        let admin_id = Uuid::new_v4();
        user::ActiveModel {
            id: Set(admin_id),
            email: Set(email_norm.clone()),
            password_hash: Set(password_hash),
            role: Set(ROLE_SUPER_ADMIN.to_owned()),
            tg_chat_id: Set(String::new()),
            ..Default::default()
        }
        .insert(&txn)
        .await?;
        // All three rows must exist or none may exist: a partial admin
        // account cannot safely be treated as an already-completed bootstrap.
        let ws_id = Uuid::new_v4();
        let ws_name = email_norm
            .split('@')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("admin")
            .to_owned();
        workspace::ActiveModel {
            id: Set(ws_id),
            kind: Set("personal".to_owned()),
            name: Set(ws_name),
            status: Set("active".to_owned()),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(&txn)
        .await?;
        workspace_member::ActiveModel {
            workspace_id: Set(ws_id),
            user_id: Set(admin_id),
        }
        .insert(&txn)
        .await?;
        txn.commit().await?;
        tracing::info!(user_id = %admin_id, outcome = "bootstrap_created", "bootstrap admin created");
        Ok(outcome)
    }
}

/// Strong random password: 28 chars from an unambiguous alphabet,
/// rejection-sampled from `UUIDv4` bytes to avoid modulo bias.
#[must_use]
pub fn generate_strong_password() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let limit = 256 - (256 % ALPHABET.len());
    let mut out = String::with_capacity(28);
    while out.len() < 28 {
        for byte in sha256::random_bytes_32() {
            let b = usize::from(byte);
            if b < limit && out.len() < 28 {
                out.push(ALPHABET[b % ALPHABET.len()] as char);
            }
        }
    }
    out
}
