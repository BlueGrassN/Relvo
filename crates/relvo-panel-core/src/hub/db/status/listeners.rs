//! A 304 proves the signed configuration, not that the agent still serves
//! its listeners. Mask the previous session with one durable bit per node.
//! The authenticated slot's push lock serializes replacement, resume and
//! commits. Only the missing IDs are volatile; losing them keeps the mask.

use super::{DbRouteStatusSink, NodeSnapshot, RouteStatusUpsert, status, view};
use crate::error::ApiError;
use crate::services::quota::{begin_immediate, map_db};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
    QueryTrait, sea_query::Expr,
};
use std::collections::HashSet;
use uuid::Uuid;

pub(super) struct Recheck {
    version: i64,
    missing: HashSet<Uuid>,
}

#[derive(Default)]
pub(super) struct Batch {
    pub(super) complete: bool,
    confirmed: HashSet<Uuid>,
    intermediate: Vec<Uuid>,
}

impl DbRouteStatusSink {
    /// Executed before serving requests, including after an unclean exit.
    pub async fn reset_on_startup(db: &DatabaseConnection) -> Result<(), ApiError> {
        Self::invalidate(db, None).await
    }

    pub(super) async fn invalidate_session(&self, node: Uuid) -> Result<(), ApiError> {
        self.rechecks.remove(&node);
        if let Err(error) = Self::invalidate(&self.db, Some(node)).await {
            // A failed marker write must not leave an apparently healthy
            // listener behind. Use an independent transaction and still
            // reject a replacement connection until masking is reliable.
            let txn = begin_immediate(&self.db).await?;
            Self::clear_positive(&txn, Some(node), None).await?;
            txn.commit().await.map_err(map_db)?;
            return Err(error);
        }
        Ok(())
    }

    async fn invalidate(db: &DatabaseConnection, node: Option<Uuid>) -> Result<(), ApiError> {
        use view::Column as V;
        let txn = begin_immediate(db).await?;
        let mut mask = view::Entity::update_many()
            .col_expr(V::StatusPending, Expr::val(true))
            .filter(V::StatusPending.eq(false));
        if let Some(id) = node {
            mask = mask.filter(V::NodeId.eq(id));
        }
        let changed = mask.exec(&txn).await.map_err(map_db)?;
        // Avoid even scanning a signed node's route rows on disconnect
        // or repeated authentication. No previous view means no marker.
        if let Some(id) = node {
            if changed.rows_affected == 0 {
                match view::Entity::find_by_id(id)
                    .select_only()
                    .column(V::StatusPending)
                    .into_tuple::<bool>()
                    .one(&txn)
                    .await
                    .map_err(map_db)?
                {
                    Some(true) => {}
                    Some(false) => return Err(ApiError::internal("listener invalidation failed")),
                    None => Self::clear_positive(&txn, node, None).await?,
                }
            }
        } else {
            Self::clear_positive(&txn, None, None).await?;
        }
        txn.commit().await.map_err(map_db)
    }

    async fn clear_positive(
        txn: &DatabaseTransaction,
        node: Option<Uuid>,
        version: Option<i64>,
    ) -> Result<(), ApiError> {
        use status::Column as C;
        let mut update = status::Entity::update_many()
            .col_expr(C::ActualListenPort, Expr::val(None::<i32>))
            .col_expr(C::State, Expr::val("pending"))
            .col_expr(C::UpdatedAt, Expr::val(chrono::Utc::now()))
            .filter(C::State.is_in(["received", "bound", "synced"]));
        if let Some(node) = node {
            update = update.filter(C::NodeId.eq(node));
        } else {
            let signed = view::Entity::find()
                .select_only()
                .column(view::Column::NodeId)
                .into_query();
            update = update.filter(C::NodeId.not_in_subquery(signed));
        }
        if let Some(version) = version {
            update = update.filter(C::ReportedVersion.eq(version));
        }
        update.exec(txn).await.map_err(map_db)?;
        Ok(())
    }

    pub(super) async fn begin_recheck(
        &self,
        node: Uuid,
        snap: &NodeSnapshot,
        unchanged: bool,
    ) -> Result<(), ApiError> {
        let version = i64::try_from(snap.config_version)
            .map_err(|_| ApiError::internal("invalid node snapshot version"))?;
        if unchanged && !snap.rules.is_empty() {
            let missing = snap
                .rules
                .iter()
                .map(|r| Uuid::parse_str(&r.rule_id))
                .collect::<Result<HashSet<_>, _>>()
                .map_err(|_| ApiError::internal("invalid signed rule id"))?;
            if missing.len() != snap.rules.len() {
                return Err(ApiError::internal("duplicate signed rule id"));
            }
            self.rechecks.insert(node, Recheck { version, missing });
            return Ok(());
        }
        // Full replay at the same generation can follow a partial or failed
        // apply. Clear only these old positives before permitting individual
        // progress again. A new generation already masks all older rows.
        let txn = begin_immediate(&self.db).await?;
        if Self::release(&txn, node, version).await? {
            Self::clear_positive(&txn, Some(node), Some(version)).await?;
        }
        txn.commit().await.map_err(map_db)
    }

    pub(super) async fn release(
        txn: &DatabaseTransaction,
        node: Uuid,
        version: i64,
    ) -> Result<bool, ApiError> {
        use view::Column as V;
        let changed = view::Entity::update_many()
            .col_expr(V::StatusPending, Expr::val(false))
            .filter(V::NodeId.eq(node))
            .filter(V::Version.eq(version))
            .filter(V::StatusPending.eq(true))
            .exec(txn)
            .await
            .map_err(map_db)?;
        Ok(changed.rows_affected == 1)
    }

    /// Only bound, current-generation rows admitted by both the exact signed
    /// port check and transactional placement check can affect progress.
    pub(super) fn check_batch<'a>(
        &self,
        node: Uuid,
        version: i64,
        rows: impl Iterator<Item = &'a RouteStatusUpsert>,
    ) -> Batch {
        let mut batch = Batch::default();
        let Some(state) = self.rechecks.get(&node).filter(|s| s.version == version) else {
            return batch;
        };
        for row in rows {
            if matches!(row.state.as_str(), "received" | "bound") {
                batch.intermediate.push(row.route_id);
            } else if state.missing.contains(&row.route_id) {
                // A failed or inactive row overwrites its former success in
                // this transaction and therefore needs no further masking.
                batch.confirmed.insert(row.route_id);
            }
        }
        batch.complete =
            batch.intermediate.is_empty() && batch.confirmed.len() == state.missing.len();
        batch
    }

    /// Never forget a missing route before the transaction has committed.
    pub(super) fn commit_batch(&self, node: Uuid, version: i64, batch: Batch) {
        if let Some(mut state) = self.rechecks.get_mut(&node) {
            if state.version != version || batch.complete {
                drop(state);
                self.rechecks.remove(&node);
                return;
            }
            for id in batch.confirmed {
                state.missing.remove(&id);
            }
            state.missing.extend(batch.intermediate);
        }
    }
}
