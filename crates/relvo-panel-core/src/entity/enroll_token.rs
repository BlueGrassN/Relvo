//! `enroll_token` table entity (one-time node enrollment token; migration
//! `m0012_enroll_token`).
//!
//! Only the SHA-256 hash of the token is stored (hex, domain-separated
//! digest computed in `services::node::enroll`); the plaintext token is
//! never persisted. `Debug` redacts the hash to keep credential-adjacent
//! material out of logs, following the `user::Model` pattern.

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use std::fmt;

#[derive(Clone, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "enroll_token")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub node_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("enroll_token::Model")
            .field("id", &self.id)
            .field("node_id", &self.node_id)
            .field("token_hash", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::node::Entity",
        from = "Column::NodeId",
        to = "super::node::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Node,
}

related!(node, Node);

impl ActiveModelBehavior for ActiveModel {}
