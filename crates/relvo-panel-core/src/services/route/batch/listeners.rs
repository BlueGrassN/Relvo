//! A request-local listener view. Reuse is only safe after the normal
//! ingress locks and when the database proves no other commit intervened.
use sea_orm::{ConnectionTrait, DbBackend, Statement};

use super::super::ports::{ExistingRoute, load_existing};
use crate::{error::ApiError, services::quota::map_db};

#[derive(Debug, PartialEq, Eq)]
enum Snapshot {
    Immediate,
    Sqlite {
        connection: String,
        version: i64,
        changes: i64,
    },
    Postgres {
        ceiling: i64,
        writer: i64,
    },
}

impl Snapshot {
    fn follows(&self, last: &Self) -> bool {
        if let (
            Self::Postgres { ceiling, .. },
            Self::Postgres {
                ceiling: previous,
                writer,
            },
        ) = (self, last)
        {
            // Both snapshots have empty in-progress lists. The only new
            // visible xid we can account for is the previous item itself.
            return ceiling == previous
                || (writer == previous && writer.checked_add(1) == Some(*ceiling));
        }
        self == last
    }
}

#[derive(Default)]
pub(in crate::services::route) struct Listeners {
    atomic: bool,
    last: Option<Snapshot>,
    rows: Vec<ExistingRoute>,
}

impl Listeners {
    pub(super) fn new(atomic: bool) -> Self {
        Self {
            atomic,
            ..Self::default()
        }
    }

    async fn stamp<C: ConnectionTrait>(&self, db: &C) -> Result<Option<Snapshot>, ApiError> {
        let backend = db.get_database_backend();
        let sql = match backend {
            DbBackend::Sqlite if self.atomic => return Ok(Some(Snapshot::Immediate)),
            DbBackend::Sqlite => {
                // data_version is connection-local and only sees other
                // connections. Detect pool rotation and same-connection
                // writes separately. No persistent schema or request data.
                db.execute_unprepared("CREATE TEMP TABLE IF NOT EXISTS relvo_batch_connection AS SELECT hex(randomblob(16)) AS nonce")
                    .await.map_err(map_db)?;
                "SELECT nonce, data_version, total_changes() AS changes
                 FROM temp.relvo_batch_connection CROSS JOIN pragma_data_version"
            }
            DbBackend::Postgres => {
                "SELECT txid_snapshot_xmax(s) AS ceiling, txid_current() AS writer
                 FROM txid_current_snapshot() AS s
                 WHERE NOT EXISTS (SELECT 1 FROM txid_snapshot_xip(s))"
            }
            _ => return Ok(None),
        };
        let Some(row) = db
            .query_one_raw(Statement::from_string(backend, sql))
            .await
            .map_err(map_db)?
        else {
            return Ok(None);
        };
        Ok(Some(if backend == DbBackend::Sqlite {
            Snapshot::Sqlite {
                connection: row.try_get("", "nonce").map_err(map_db)?,
                version: row.try_get("", "data_version").map_err(map_db)?,
                changes: row.try_get("", "changes").map_err(map_db)?,
            }
        } else {
            Snapshot::Postgres {
                ceiling: row.try_get("", "ceiling").map_err(map_db)?,
                writer: row.try_get("", "writer").map_err(map_db)?,
            }
        }))
    }

    pub(in crate::services::route) async fn refresh<C: ConnectionTrait>(
        &mut self,
        db: &C,
    ) -> Result<&[ExistingRoute], ApiError> {
        let current = self.stamp(db).await?;
        if !current
            .as_ref()
            .zip(self.last.as_ref())
            .is_some_and(|(now, old)| now.follows(old))
        {
            self.last = None;
            self.rows = load_existing(db).await?;
        }
        self.last = current;
        Ok(&self.rows)
    }

    pub(super) async fn inserted<C: ConnectionTrait>(
        &mut self,
        db: &C,
        row: ExistingRoute,
    ) -> Result<(), ApiError> {
        // Capture the writer's own changes under BEGIN IMMEDIATE. On
        // PostgreSQL always compare against the snapshot *before* loading.
        if let Some(Snapshot::Sqlite { changes, .. }) = &mut self.last {
            let stmt =
                Statement::from_string(DbBackend::Sqlite, "SELECT total_changes() AS changes");
            *changes = db
                .query_one_raw(stmt)
                .await
                .map_err(map_db)?
                .ok_or_else(|| ApiError::internal("missing change counter"))?
                .try_get("", "changes")
                .map_err(map_db)?;
        }
        self.rows.push(row);
        Ok(())
    }

    pub(super) fn invalidate(&mut self) {
        self.last = None;
    }
}
