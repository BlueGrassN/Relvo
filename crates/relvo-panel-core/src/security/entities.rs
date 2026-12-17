//! Sea-ORM entities for the `m0040_security` tables.
//!
//! Column types mirror the migration. These models store only hashes
//! of invite codes and never persist alert secrets.

/// Persistent escalating lockout row (`login_lockout`).
pub mod login_lockout {
    use chrono::{DateTime, Utc};
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "login_lockout")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub subject_kind: String,
        pub subject_key: String,
        pub failure_count: i64,
        pub lockout_count: i64,
        pub locked_until: Option<DateTime<Utc>>,
        pub last_failure_at: Option<DateTime<Utc>>,
        pub created_at: DateTime<Utc>,
        pub updated_at: DateTime<Utc>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Append-only security audit row (`security_event`).
pub mod security_event {
    use chrono::{DateTime, Utc};
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "security_event")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub actor_user_id: Option<Uuid>,
        pub action: String,
        pub target_user_id: Option<Uuid>,
        pub target_label: Option<String>,
        pub client_ip: Option<String>,
        pub outcome: String,
        pub detail_json: Option<String>,
        pub created_at: DateTime<Utc>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// One-time invite code, hash at rest (`invite_code`).
pub mod invite_code {
    use chrono::{DateTime, Utc};
    use sea_orm::entity::prelude::*;
    use std::fmt;

    #[derive(Clone, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "invite_code")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        #[sea_orm(unique)]
        pub code_hash: String,
        pub created_by: Uuid,
        pub used_by: Option<Uuid>,
        pub expires_at: Option<DateTime<Utc>>,
        pub created_at: DateTime<Utc>,
        pub used_at: Option<DateTime<Utc>>,
    }

    impl fmt::Debug for Model {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("invite_code::Model")
                .field("id", &self.id)
                .field("code_hash", &"[REDACTED]")
                .field("created_by", &self.created_by)
                .field("used_by", &self.used_by)
                .field("expires_at", &self.expires_at)
                .field("created_at", &self.created_at)
                .field("used_at", &self.used_at)
                .finish()
        }
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Singleton security settings row (`security_setting`, `id = 1`).
/// Non-secret configuration only — see migration doc.
pub mod security_setting {
    use chrono::{DateTime, Utc};
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
    #[sea_orm(table_name = "security_setting")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: i32,
        pub registration_mode: String,
        pub invite_ttl_hours: i64,
        pub alert_tg_enabled: bool,
        pub alert_tg_chat_id: Option<String>,
        pub alert_tg_api_base: Option<String>,
        pub alert_webhook_enabled: bool,
        pub alert_webhook_url: Option<String>,
        pub alert_smtp_enabled: bool,
        pub alert_smtp_host: Option<String>,
        pub alert_smtp_port: i32,
        pub alert_smtp_from: Option<String>,
        pub alert_smtp_to: Option<String>,
        pub updated_at: DateTime<Utc>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}
