//! Commit bound route reports in small sets. The node generation and
//! placement are checked inside the same transaction as the write.

use std::collections::HashSet;

use async_trait::async_trait;
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, DbBackend, EntityTrait, QueryFilter,
    QuerySelect, Set, sea_query::OnConflict,
};
use uuid::Uuid;

use super::DbSnapshotSource;
use crate::entity::{node, route_node_status as status};
use crate::error::ApiError;
use crate::hub::seams::{
    NodeSnapshot, RouteStatusSink, RouteStatusUpsert, SnapshotSource, StatusResult,
};
use crate::services::quota::{begin_immediate, map_db};

pub struct DbRouteStatusSink {
    db: DatabaseConnection,
}

impl DbRouteStatusSink {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    async fn store<'a>(
        txn: &DatabaseTransaction,
        rows: impl Iterator<Item = &'a RouteStatusUpsert>,
    ) -> Result<(), ApiError> {
        use status::Column as C;
        let now = chrono::Utc::now();
        let models: Vec<_> = rows
            .map(|row| status::ActiveModel {
                route_id: Set(row.route_id),
                node_id: Set(row.node_id),
                state: Set(row.state.clone()),
                last_error: Set(row.last_error.clone()),
                applied_version: Set(row.applied_version),
                updated_at: Set(now),
            })
            .collect();
        if !models.is_empty() {
            status::Entity::insert_many(models)
                .on_conflict(
                    OnConflict::columns([C::RouteId, C::NodeId])
                        .update_columns([C::State, C::LastError, C::AppliedVersion, C::UpdatedAt])
                        .to_owned(),
                )
                .exec_without_returning(txn)
                .await
                .map_err(map_db)?;
        }
        Ok(())
    }
}

#[async_trait]
impl RouteStatusSink for DbRouteStatusSink {
    async fn upsert(&self, row: &RouteStatusUpsert) -> Result<(), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        Self::store(&txn, std::iter::once(row)).await?;
        txn.commit().await.map_err(map_db)
    }

    async fn upsert_bound(
        &self,
        _snapshots: &dyn SnapshotSource,
        rows: &[RouteStatusUpsert],
    ) -> Result<Vec<StatusResult>, ApiError> {
        let Some(first) = rows.first() else {
            return Ok(Vec::new());
        };
        let node = first.node_id;
        if node.is_nil() || rows.iter().any(|row| row.node_id != node) {
            return Err(ApiError::internal("invalid status batch node"));
        }
        let txn = begin_immediate(&self.db).await?;
        let query = node::Entity::find_by_id(node)
            .select_only()
            .column(node::Column::ConfigVersion);
        let query = if self.db.get_database_backend() == DbBackend::Postgres {
            query.lock_exclusive()
        } else {
            query
        };
        let version = query
            .into_tuple::<i64>()
            .one(&txn)
            .await
            .map_err(map_db)?
            .ok_or_else(|| ApiError::internal("route status node no longer registered"))?;
        let ids: Vec<_> = rows.iter().map(|row| row.route_id).collect();
        let bound = DbSnapshotSource::bound_routes(&txn, node, &ids).await?;
        let outcomes: Vec<_> = rows
            .iter()
            .map(|row| {
                if row.applied_version < version {
                    StatusResult::Superseded
                } else if row.applied_version != version || !bound.contains(&row.route_id) {
                    StatusResult::Unbound
                } else {
                    StatusResult::Stored
                }
            })
            .collect();
        Self::store(
            &txn,
            rows.iter().zip(&outcomes).filter_map(|(row, outcome)| {
                matches!(outcome, StatusResult::Stored).then_some(row)
            }),
        )
        .await?;
        txn.commit().await.map_err(map_db)?;
        Ok(outcomes)
    }

    async fn needs_replay(&self, node: Uuid, snap: &NodeSnapshot) -> Result<bool, ApiError> {
        use status::Column as C;
        if snap.rules.is_empty() {
            return Ok(false);
        }
        let version = i64::try_from(snap.config_version)
            .map_err(|_| ApiError::internal("invalid node snapshot version"))?;
        let received: HashSet<_> = status::Entity::find()
            .select_only()
            .column(C::RouteId)
            .filter(C::NodeId.eq(node))
            .filter(C::AppliedVersion.eq(version))
            .filter(C::State.eq("synced"))
            .filter(C::LastError.eq(""))
            .into_tuple::<Uuid>()
            .all(&self.db)
            .await
            .map_err(map_db)?
            .into_iter()
            .collect();
        Ok(snap
            .rules
            .iter()
            .any(|rule| !Uuid::parse_str(&rule.rule_id).is_ok_and(|id| received.contains(&id))))
    }
}
