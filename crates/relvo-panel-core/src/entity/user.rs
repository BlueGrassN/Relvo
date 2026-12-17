//! `user` table entity (migration `m0001_workspace_user`).
//!
//! `password_hash` is credential material: `Model` deliberately does not
//! derive `Debug`; the manual impl redacts it as `[REDACTED]`.

use sea_orm::entity::prelude::*;
use serde_json::Value;
use std::fmt;

#[derive(Clone, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub email: String,
    pub password_hash: String,
    pub role: String,
    pub tg_chat_id: String,
    #[sea_orm(unique)]
    pub external_ref: Option<String>,
    pub metadata: Option<Value>,
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("user::Model")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.role)
            .field("tg_chat_id", &self.tg_chat_id)
            .field("external_ref", &self.external_ref)
            .field("metadata", &self.metadata)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::workspace_member::Entity")]
    WorkspaceMember,
}

related!(workspace_member, WorkspaceMember);

impl ActiveModelBehavior for ActiveModel {}
