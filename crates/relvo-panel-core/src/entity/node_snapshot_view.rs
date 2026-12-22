//! Last canonical, generation-neutral snapshot sent/considered for a node.
//! The digest is persisted, never the signed body or any hop credentials.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "node_snapshot_view")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: Uuid,
    pub version: i64,
    pub fingerprint: Vec<u8>,
    /// Binds the acknowledged full or delta digest to this node's complete view.
    pub confirmed_hash: Option<Vec<u8>>,
    /// Old listener receipts are hidden until the current session verifies them.
    pub status_pending: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
