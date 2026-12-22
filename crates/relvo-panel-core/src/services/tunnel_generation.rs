//! Negotiated views must not share a generation when their signed bytes differ.
//! Keep the version floor across reconnects and panel restarts; an unchanged
//! direct-only view does not advance simply because the peer changed versions.

use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, Set,
    sea_query::Expr,
};
use uuid::Uuid;

use crate::entity::{node, node_snapshot_view};
use crate::error::ApiError;

/// Caller holds the node write lock through the *same* consistent transaction
/// that built the view (SQLite IMMEDIATE, Postgres REPEATABLE READ + FOR UPDATE).
/// The fingerprint covers the complete signed content with versions zeroed,
/// including the required-extension list, but no timestamps or signatures.
pub(crate) async fn record_view(
    txn: &DatabaseTransaction,
    node_id: Uuid,
    current_db_version: i64,
    fingerprint: &[u8],
) -> Result<u64, ApiError> {
    if fingerprint.len() != 32 {
        return Err(ApiError::internal("invalid node snapshot fingerprint"));
    }
    let previous = node_snapshot_view::Entity::find_by_id(node_id)
        .one(txn)
        .await?;
    let floor = current_db_version.max(0);
    let version = match &previous {
        // Route/group writes may already have advanced the durable generation.
        Some(last) if last.fingerprint != fingerprint && floor <= last.version => last
            .version
            .checked_add(1)
            .ok_or_else(|| ApiError::internal("node snapshot generation exhausted"))?,
        Some(last) => floor.max(last.version),
        None => floor,
    };
    if current_db_version != version {
        let changed = node::Entity::update_many()
            .col_expr(node::Column::ConfigVersion, Expr::val(version))
            .filter(node::Column::Id.eq(node_id))
            .filter(node::Column::ConfigVersion.eq(current_db_version))
            .exec(txn)
            .await?;
        if changed.rows_affected != 1 {
            return Err(ApiError::internal(
                "node snapshot generation changed concurrently",
            ));
        }
    }
    match previous {
        Some(last) if last.version == version && last.fingerprint == fingerprint => {}
        Some(last) => {
            // The live status projection excludes all earlier generations.
            // A new signed view can publish individual fresh reports again.
            let pending = last.status_pending;
            let mut row: node_snapshot_view::ActiveModel = last.into();
            row.fingerprint = Set(fingerprint.to_vec());
            row.version = Set(version);
            row.confirmed_hash = Set(None);
            if pending {
                row.status_pending = Set(false);
            }
            row.update(txn).await?;
        }
        None => {
            node_snapshot_view::ActiveModel {
                node_id: Set(node_id),
                version: Set(version),
                fingerprint: Set(fingerprint.to_vec()),
                confirmed_hash: Set(None),
                status_pending: Set(false),
            }
            .insert(txn)
            .await?;
        }
    }
    u64::try_from(version).map_err(|_| ApiError::internal("invalid snapshot generation"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{Migrator, connect};
    use crate::services::quota::begin_immediate;
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    async fn view_transitions_reuse_unmodified_content_and_keep_rollback_floor() {
        let db = connect("sqlite::memory:").await.expect("open");
        Migrator::up(&db, None).await.expect("migrate");
        let id = Uuid::new_v4();
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite,
            "INSERT INTO node (id, origin, name, status, port_pool_spec, reserved_ports, listen_ips, public_addrs, tunnel_endpoint, ed25519_pubkey, billing_reset_day, node_billing_direction, over_limit_action, config_version) VALUES (?, 'local', 'peer', 'online', '', '', '[]', '[]', '{}', '', 1, 'nic_bidir_rx_plus_tx', 'alert', 15)", [id.into()])).await.unwrap();
        for (actual, marker, expect, retained) in [
            (15, 1, 15, false),
            (15, 1, 15, true),
            (15, 2, 16, false),
            (16, 2, 16, true),
            (16, 1, 17, false),
        ] {
            let txn = begin_immediate(&db).await.unwrap();
            let node = node::Entity::find_by_id(id)
                .one(&txn)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(node.config_version, actual);
            assert_eq!(
                record_view(&txn, id, actual, &[marker; 32]).await.unwrap(),
                expect
            );
            let view = node_snapshot_view::Entity::find_by_id(id)
                .one(&txn)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(view.confirmed_hash, retained.then(|| vec![42; 32]));
            let mut ack = node_snapshot_view::ActiveModel::from(view);
            ack.confirmed_hash = Set(Some(vec![42; 32]));
            ack.update(&txn).await.unwrap();
            txn.commit().await.unwrap();
        }
        let txn = begin_immediate(&db).await.unwrap();
        assert_eq!(record_view(&txn, id, 17, &[3; 32]).await.unwrap(), 18);
        txn.rollback().await.unwrap();
        let row = node_snapshot_view::Entity::find_by_id(id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.version, 17);
        assert_eq!(row.fingerprint, [1; 32]);
        assert_eq!(row.confirmed_hash, Some(vec![42; 32]));
        let txn = begin_immediate(&db).await.unwrap();
        node::Entity::update_many()
            .col_expr(node::Column::ConfigVersion, Expr::val(20_i64))
            .filter(node::Column::Id.eq(id))
            .exec(&txn)
            .await
            .unwrap();
        assert_eq!(record_view(&txn, id, 20, &[1; 32]).await.unwrap(), 20);
        let view = node_snapshot_view::Entity::find_by_id(id)
            .one(&txn)
            .await
            .unwrap()
            .unwrap();
        assert!(view.confirmed_hash.is_none());
        txn.commit().await.unwrap();
    }
}
