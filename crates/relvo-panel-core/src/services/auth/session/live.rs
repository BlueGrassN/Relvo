//! Cookie session for long-lived responses. Keep only a digest, never the
//! browser credential. One indexed query checks the current account, session,
//! workspace status and membership in a single database snapshot, reused
//! by ordinary authenticated requests.
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sea_orm::sea_query::{Expr, ExprTrait, Query};
use sea_orm::{
    ColumnTrait, Condition, EntityTrait, JoinType, QueryFilter, QuerySelect, RelationTrait,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use super::{SessionStore, row_to_subject};
use crate::entity::{session, user, workspace, workspace_member};
use crate::error::ApiError;
use crate::services::auth::sha256::sha256_hex;
use crate::traits::AuthSubject;

#[derive(Clone)]
pub(super) enum Revocation {
    Session(Uuid),
    User(Uuid),
    TokenHash(String),
}

pub struct LiveSession {
    store: Arc<SessionStore>,
    token_hash: String,
    id: Uuid,
    pub subject: AuthSubject,
    pub expires_at: DateTime<Utc>,
    changes: broadcast::Receiver<Revocation>,
}

impl SessionStore {
    pub async fn open_live(self: &Arc<Self>, token: &str) -> Result<LiveSession, ApiError> {
        let changes = self.revocations.subscribe();
        let token_hash = sha256_hex(token.as_bytes());
        let row = self
            .live_row(&token_hash)
            .await?
            .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
        let subject = row_to_subject(&row)
            .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
        Ok(LiveSession {
            store: self.clone(),
            token_hash,
            id: row.id,
            subject,
            expires_at: row.expires_at,
            changes,
        })
    }

    pub(super) async fn live_row(&self, digest: &str) -> Result<Option<session::Model>, ApiError> {
        let member = Query::select()
            .expr(Expr::val(1))
            .from(workspace_member::Entity)
            .inner_join(
                workspace::Entity,
                Expr::col((
                    workspace_member::Entity,
                    workspace_member::Column::WorkspaceId,
                ))
                .equals((workspace::Entity, workspace::Column::Id)),
            )
            .and_where(
                Expr::col((
                    workspace_member::Entity,
                    workspace_member::Column::WorkspaceId,
                ))
                .equals((session::Entity, session::Column::TenantId)),
            )
            .and_where(
                Expr::col((workspace_member::Entity, workspace_member::Column::UserId))
                    .equals((session::Entity, session::Column::UserId)),
            )
            .and_where(workspace::Column::Status.eq("active"))
            .to_owned();
        Ok(session::Entity::find()
            .join(JoinType::InnerJoin, session::Relation::User.def())
            .filter(session::Column::TokenHash.eq(digest))
            .filter(session::Column::ExpiresAt.gt(Utc::now()))
            // Demotion as well as promotion requires a new login, never
            // retain a session with scopes minted for the previous role.
            .filter(
                Expr::col((session::Entity, session::Column::Role))
                    .equals((user::Entity, user::Column::Role)),
            )
            .filter(
                Condition::any()
                    .add(session::Column::TenantId.is_null())
                    .add(Expr::exists(member)),
            )
            .one(&self.db)
            .await?)
    }
}

impl LiveSession {
    /// Revalidate before disclosing data. Errors always close the stream.
    pub async fn refresh(&mut self) -> bool {
        match self.store.live_row(&self.token_hash).await {
            Ok(Some(row))
                if row.id == self.id
                    && row.user_id == self.subject.user_id
                    && row.tenant_id == self.subject.tenant_id
                    && row.role == self.subject.role =>
            {
                let Some(fresh) = row_to_subject(&row) else {
                    return false;
                };
                if fresh.scopes != self.subject.scopes
                    || fresh.auth_method != self.subject.auth_method
                {
                    return false;
                }
                self.expires_at = row.expires_at;
                true
            }
            _ => false,
        }
    }

    /// Prompt invalidation for local signout, kick and eviction. Unrelated
    /// users' changes never trigger a SQL query; if signals were missed the
    /// caller rechecks the authoritative row rather than trusting the channel.
    pub async fn changed(&mut self) {
        loop {
            match self.changes.recv().await {
                Ok(Revocation::Session(id)) if id == self.id => return,
                Ok(Revocation::User(id)) if id == self.subject.user_id => return,
                Ok(Revocation::TokenHash(hash)) if hash == self.token_hash => return,
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }
}
