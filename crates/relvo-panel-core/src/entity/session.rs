//! `session` table entity (cookie sessions; migration
//! `m0003_auth_sessions`). Only SHA-256 hashes of the session and
//! CSRF tokens are stored; `Debug` redacts both hashes.

use chrono::{DateTime, Utc};
use sea_orm::entity::prelude::*;
use std::fmt;

#[derive(Clone, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "session")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub token_hash: String,
    pub user_id: Uuid,
    pub role: String,
    pub tenant_id: Option<Uuid>,
    pub scopes_json: String,
    pub auth_method: String,
    pub csrf_hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("session::Model")
            .field("id", &self.id)
            .field("token_hash", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .field("role", &self.role)
            .field("tenant_id", &self.tenant_id)
            .field("scopes_json", &self.scopes_json)
            .field("auth_method", &self.auth_method)
            .field("csrf_hash", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::user::Entity",
        from = "Column::UserId",
        to = "super::user::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    User,
}

related!(user, User);

impl ActiveModelBehavior for ActiveModel {}
