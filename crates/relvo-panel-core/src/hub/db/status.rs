//! Commit bound route reports in small sets. The node generation and
//! placement are checked inside the same transaction as the write.

use crate::traits::{EventBus, PanelEvent};
use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use dashmap::DashMap;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DatabaseTransaction, DbBackend, EntityTrait,
    QueryFilter, QuerySelect, QueryTrait, Set,
    sea_query::{Expr, OnConflict},
};
use uuid::Uuid;

use super::DbSnapshotSource;
use crate::entity::{node, node_snapshot_view as view, route_node_status as status};
use crate::error::ApiError;
use crate::hub::seams::{
    INACTIVE_NOTICE, NodeSnapshot, RouteStatusSink, RouteStatusUpsert, SnapshotSource,
    StatusResult, ViewConfirmation,
};
use crate::hub::stages::ExpectedReport;
use crate::services::quota::{begin_immediate, map_db};

mod listeners;

pub struct DbRouteStatusSink {
    db: DatabaseConnection,
    bus: Option<Arc<dyn EventBus>>,
    rechecks: DashMap<Uuid, listeners::Recheck>,
}

fn same_listener(row: &RouteStatusUpsert, previous: Option<&status::Model>) -> bool {
    previous.is_some_and(|old| {
        ((row.state == "synced" && old.applied_version == row.applied_version) || row.inactive())
            && old.state == row.state
            && old.reported_version == row.applied_version
            && old.last_error == row.last_error
            && old.actual_listen_port == row.actual_listen_port.map(|p| i32::from(p.get()))
    })
}

impl DbRouteStatusSink {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            bus: None,
            rechecks: DashMap::new(),
        }
    }

    #[must_use]
    pub fn with_bus(mut self, bus: Arc<dyn EventBus>) -> Self {
        self.bus = Some(bus);
        self
    }

    async fn store<'a>(
        &self,
        txn: &DatabaseTransaction,
        rows: impl Iterator<Item = &'a RouteStatusUpsert>,
    ) -> Result<(), ApiError> {
        use status::Column as C;
        let now = chrono::Utc::now();
        let rows: Vec<_> = rows.collect();
        let Some(first) = rows.first() else {
            return Ok(());
        };
        let previous: HashMap<_, _> = status::Entity::find()
            .filter(C::NodeId.eq(first.node_id))
            .filter(C::RouteId.is_in(rows.iter().map(|s| s.route_id)))
            .all(txn)
            .await
            .map_err(map_db)?
            .into_iter()
            .map(|item| (item.route_id, item))
            .collect();
        let models: Vec<_> = rows
            .iter()
            .filter(|row| !same_listener(row, previous.get(&row.route_id)))
            .map(|row| status::ActiveModel {
                route_id: Set(row.route_id),
                node_id: Set(row.node_id),
                state: Set(row.state.clone()),
                last_error: Set(row.last_error.clone()),
                reported_version: Set(row.applied_version),
                applied_version: Set(if row.state == "synced" {
                    row.applied_version
                } else {
                    previous
                        .get(&row.route_id)
                        .map_or(0, |item| item.applied_version)
                }),
                actual_listen_port: Set(row.actual_listen_port.map(|port| i32::from(port.get()))),
                updated_at: Set(now),
            })
            .collect();
        if !models.is_empty() {
            status::Entity::insert_many(models)
                .on_conflict(
                    OnConflict::columns([C::RouteId, C::NodeId])
                        .update_columns([
                            C::State,
                            C::LastError,
                            C::AppliedVersion,
                            C::ReportedVersion,
                            C::ActualListenPort,
                            C::UpdatedAt,
                        ])
                        .to_owned(),
                )
                .exec_without_returning(txn)
                .await
                .map_err(map_db)?;
        }
        if let Some(bus) = &self.bus {
            let transitions: Vec<_> = rows
                .iter()
                .filter(|row| {
                    if !matches!(row.state.as_str(), "synced" | "failed") {
                        return false;
                    }
                    !previous.get(&row.route_id).is_some_and(|old| {
                        (old.reported_version == row.applied_version
                            && old.state == row.state
                            && old.last_error == row.last_error)
                            || (row.state == "synced"
                                && old.applied_version == row.applied_version
                                && old.state != "failed")
                    })
                })
                .map(|row| {
                    serde_json::json!({
                        "route_id":row.route_id,
                        "node_id":row.node_id,
                        "version":row.applied_version,
                        "sync_status":row.state,
                        "actual_listen_port":row.actual_listen_port,
                    })
                })
                .collect();
            if !transitions.is_empty() {
                bus.stage(
                    txn,
                    &PanelEvent {
                        event_id: Uuid::new_v4(),
                        event_type: "route.status.batch".into(),
                        actor_id: Some(first.node_id),
                        payload: serde_json::Value::Array(transitions),
                        occurred_at_unix: now.timestamp(),
                    },
                )
                .await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl RouteStatusSink for DbRouteStatusSink {
    async fn upsert(&self, row: &RouteStatusUpsert) -> Result<(), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        self.store(&txn, std::iter::once(row)).await?;
        txn.commit().await.map_err(map_db)
    }

    async fn upsert_bound(
        &self,
        snapshots: &dyn SnapshotSource,
        rows: &[RouteStatusUpsert],
        confirmation: Option<ViewConfirmation>,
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
        let stopped: Vec<_> = rows
            .iter()
            .filter(|r| {
                r.applied_version == version && r.inactive() && !bound.contains(&r.route_id)
            })
            .map(|r| r.route_id)
            .collect();
        let consumed = if stopped.is_empty() {
            std::collections::HashSet::new()
        } else {
            snapshots
                .acknowledge_withdrawals(&txn, node, version, &stopped)
                .await?
        };
        let outcomes: Vec<_> = rows
            .iter()
            .map(|row| {
                // Consumed stops never create a status row, publish a live
                // listener, or attest the digest of the following view.
                if row.applied_version < version
                    || (row.applied_version == version
                        && row.inactive()
                        && consumed.contains(&row.route_id))
                {
                    StatusResult::Superseded
                } else if row.applied_version != version || !bound.contains(&row.route_id) {
                    StatusResult::Unbound
                } else {
                    StatusResult::Stored
                }
            })
            .collect();
        let admitted = rows
            .iter()
            .zip(&outcomes)
            .filter_map(|(row, outcome)| matches!(outcome, StatusResult::Stored).then_some(row));
        let verified = self.check_batch(node, version, admitted.clone());
        if verified.complete && !Self::release(&txn, node, version).await? {
            return Err(ApiError::internal(
                "listener confirmation lost its signed view",
            ));
        }
        self.store(&txn, admitted).await?;
        // The node generation is still locked. Never confirm a replacement
        // view using a stale, withdrawn or failed acknowledgement.
        if let Some(proof) = confirmation
            && i64::try_from(proof.version) == Ok(version)
            && rows.iter().zip(&outcomes).any(|(row, outcome)| {
                matches!(outcome, StatusResult::Stored) && row.confirms_view()
            })
        {
            use view::Column as C;
            view::Entity::update_many()
                .col_expr(C::ConfirmedHash, Expr::val(proof.hash.to_vec()))
                .filter(C::NodeId.eq(node))
                .filter(C::Version.eq(version))
                .filter(
                    Condition::any()
                        .add(C::ConfirmedHash.is_null())
                        .add(C::ConfirmedHash.ne(proof.hash.to_vec())),
                )
                .exec(&txn)
                .await
                .map_err(map_db)?;
        }
        txn.commit().await.map_err(map_db)?;
        self.commit_batch(node, version, verified);
        Ok(outcomes)
    }

    async fn confirmed(&self, node: Uuid, proof: ViewConfirmation) -> Result<bool, ApiError> {
        use view::Column as C;
        let Ok(version) = i64::try_from(proof.version) else {
            return Ok(false);
        };
        let current = node::Entity::find_by_id(node)
            .select_only()
            .column(node::Column::ConfigVersion)
            .into_query();
        let evidence = if let Some(fingerprint) = proof.empty_fingerprint {
            Condition::all()
                .add(C::ConfirmedHash.is_null())
                .add(C::Fingerprint.eq(fingerprint.to_vec()))
        } else {
            Condition::all().add(C::ConfirmedHash.eq(proof.hash.to_vec()))
        };
        Ok(view::Entity::find_by_id(node)
            .filter(C::Version.eq(version))
            .filter(C::Version.in_subquery(current))
            .filter(evidence)
            .one(&self.db)
            .await
            .map_err(map_db)?
            .is_some())
    }

    async fn require_replay(&self, node: Uuid, version: u64) -> Result<(), ApiError> {
        use view::Column as C;
        let version = i64::try_from(version)
            .map_err(|_| ApiError::internal("invalid node snapshot version"))?;
        // Run independently after a rollback, while still holding the session
        // lock. Never invalidate another generation's successful acknowledgement.
        view::Entity::update_many()
            .col_expr(C::ConfirmedHash, Expr::val(None::<Vec<u8>>))
            .filter(C::NodeId.eq(node))
            .filter(C::Version.eq(version))
            .filter(C::ConfirmedHash.is_not_null())
            .exec(&self.db)
            .await
            .map_err(map_db)?;
        Ok(())
    }

    async fn end_session(&self, node: Uuid) -> Result<(), ApiError> {
        self.invalidate_session(node).await
    }

    async fn begin_session(
        &self,
        node: Uuid,
        snap: &NodeSnapshot,
        unchanged: bool,
    ) -> Result<(), ApiError> {
        self.begin_recheck(node, snap, unchanged).await
    }

    async fn needs_replay(&self, node: Uuid, snap: &NodeSnapshot) -> Result<bool, ApiError> {
        use status::Column as C;
        if snap.rules.is_empty() {
            return Ok(false);
        }
        let version = i64::try_from(snap.config_version)
            .map_err(|_| ApiError::internal("invalid node snapshot version"))?;
        // Only a matching applied version survives a positive listener
        // reset. A signed suspension has a different terminal receipt and
        // must never advance applied_version.
        let mut received: HashMap<_, _> = status::Entity::find()
            .select_only()
            .columns([C::RouteId, C::State, C::ActualListenPort, C::LastError])
            .filter(C::NodeId.eq(node))
            .filter(C::ReportedVersion.eq(version))
            .filter(
                Condition::any()
                    .add(
                        Condition::all()
                            .add(C::State.is_in(["synced", "pending"]))
                            .add(C::AppliedVersion.eq(version))
                            .add(C::LastError.eq("")),
                    )
                    .add(
                        Condition::all()
                            .add(C::State.eq("pending"))
                            .add(C::LastError.eq(INACTIVE_NOTICE))
                            .add(C::ActualListenPort.is_null())
                            .add(C::AppliedVersion.gte(0))
                            .add(C::AppliedVersion.lt(version)),
                    ),
            )
            .into_tuple::<(Uuid, String, Option<i32>, String)>()
            .all(&self.db)
            .await
            .map_err(map_db)?
            .into_iter()
            .map(|(id, state, port, error)| (id, (state, port, error)))
            .collect();
        Ok(received.len() != snap.rules.len()
            || snap.rules.iter().any(|rule| {
                let Some((state, port, error)) = Uuid::parse_str(&rule.rule_id)
                    .ok()
                    .and_then(|id| received.remove(&id))
                else {
                    return true;
                };
                if rule.version != snap.config_version {
                    return true;
                }
                match ExpectedReport::for_rule(rule) {
                    ExpectedReport::Active(expected) => {
                        let reset = state == "pending" && port.is_none();
                        let synced =
                            state == "synced" && port.map_or(Ok(0), u32::try_from) == Ok(expected);
                        !error.is_empty() || !(reset || synced)
                    }
                    ExpectedReport::Inactive => error != INACTIVE_NOTICE,
                    ExpectedReport::Other => true,
                }
            }))
    }
}
