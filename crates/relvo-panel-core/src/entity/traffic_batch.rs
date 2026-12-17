//! `traffic_batch` table entity (migration `m0030_traffic`).
//! Composite PK `(node_id, seq_id)` is the
//! ingest idempotency key.

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "traffic_batch")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub seq_id: i64,
    pub reported_at: DateTime<Utc>,
    /// Digest of the canonical event times and per-leg counters.
    pub period_receipt_v1: Vec<u8>,
    /// Raw samples from a confirmed old placement, observed after the cutoff.
    pub quarantined_items: Option<serde_json::Value>,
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
    #[sea_orm(has_many = "super::traffic_delta::Entity")]
    TrafficDelta,
}

related!(node, Node);
related!(traffic_delta, TrafficDelta);

impl ActiveModelBehavior for ActiveModel {}
