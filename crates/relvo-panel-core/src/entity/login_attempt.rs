//! `login_attempt` table entity (DB-backed login limiter;
//! migration `m0003_auth_sessions`). Stores only the normalized
//! email, peer IP, outcome, and timestamp — never passwords.

use chrono::{DateTime, Utc};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "login_attempt")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub email_norm: String,
    pub client_ip: String,
    pub succeeded: bool,
    pub attempted_at: DateTime<Utc>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
