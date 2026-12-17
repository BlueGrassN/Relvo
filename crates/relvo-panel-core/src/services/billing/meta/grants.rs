//! Ordered locks for grant accounting and batched policy cutoffs.
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;

use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use uuid::Uuid;

use super::in_ids;
use crate::entity::{quota_grant, quota_policy};

pub async fn load_grants_for_workspaces<C: ConnectionTrait, S: BuildHasher>(
    db: &C,
    workspace_ids: &HashSet<Uuid, S>,
) -> Result<Vec<quota_grant::Model>, DbErr> {
    if workspace_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut grants = quota_grant::Entity::find()
        .filter(quota_grant::Column::WorkspaceId.is_in(in_ids(workspace_ids.iter().copied())));
    // A top-up or period rollover must not race a read-modify-write of
    // used_bytes. SQLite already serializes the flush write transaction.
    if db.get_database_backend() == sea_orm::DbBackend::Postgres {
        grants = grants
            .order_by_asc(quota_grant::Column::Id)
            .lock_exclusive();
    }
    grants.all(db).await
}

/// Load both the reset schedule and cutoff policy in one pass.
pub async fn load_policies<C: ConnectionTrait, S: BuildHasher>(
    db: &C,
    policy_ids: &HashSet<Uuid, S>,
) -> Result<HashMap<Uuid, quota_policy::Model>, DbErr> {
    if policy_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = quota_policy::Entity::find()
        .filter(quota_policy::Column::Id.is_in(in_ids(policy_ids.iter().copied())))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|p| (p.id, p)).collect())
}
