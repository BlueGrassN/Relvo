//! A durable, bounded claim for the ordinary administrator expiry alert.
//! These markers are part of the database, so restarts and archive restores
//! do not replay a deadline. No destination, user name or secret is stored.
use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, EntityTrait, QueryFilter,
    Statement,
};
use serde_json::json;
use uuid::Uuid;

use crate::{entity::quota_grant, traits::PanelEvent};

#[derive(Clone, Copy)]
enum Resource {
    Node,
    Grant,
}

impl Resource {
    async fn claim(
        self,
        tx: &DatabaseTransaction,
        now: DateTime<Utc>,
    ) -> Result<Vec<(Uuid, DateTime<Utc>)>, DbErr> {
        let table = match self {
            Self::Node => "node",
            Self::Grant => "quota_grant",
        };
        // Clear cancelled and superseded markers. Renewals can then trigger
        // once at the new deadline. Table identifiers come only from the enum.
        tx.execute_unprepared(&format!(
            "DELETE FROM expiry_notices WHERE kind='{table}' AND NOT EXISTS (
                 SELECT 1 FROM {table} r WHERE r.id=expiry_notices.resource_id
                   AND r.expires_at=expiry_notices.deadline)"
        ))
        .await?;

        let backend = tx.get_database_backend();
        let at = if backend == DbBackend::Postgres {
            "$1"
        } else {
            "?"
        };
        let sql = format!(
            "INSERT INTO expiry_notices(kind,resource_id,deadline)
             SELECT '{table}', r.id, r.expires_at FROM {table} r
             LEFT JOIN expiry_notices n ON n.kind='{table}' AND n.resource_id=r.id
             WHERE r.expires_at <= {at} AND n.resource_id IS NULL
             ORDER BY r.expires_at, r.id LIMIT 128
             ON CONFLICT(kind,resource_id) DO NOTHING RETURNING resource_id,deadline"
        );
        tx.query_all_raw(Statement::from_sql_and_values(backend, sql, [now.into()]))
            .await?
            .into_iter()
            .map(|row| {
                Ok((
                    row.try_get("", "resource_id")?,
                    row.try_get("", "deadline")?,
                ))
            })
            .collect()
    }
}

/// Called with the sweep transaction. Only committed claims reach subscribers.
pub(super) async fn collect(
    tx: &DatabaseTransaction,
    now: DateTime<Utc>,
) -> Result<Vec<PanelEvent>, DbErr> {
    let mut events = Vec::new();
    for (node, expiry) in Resource::Node.claim(tx, now).await? {
        events.push(super::sweep::panel_event(
            "node_expired",
            json!({"node_id":node,"deadline_unix":expiry.timestamp()}),
            now,
        ));
    }
    let grants = Resource::Grant.claim(tx, now).await?;
    if grants.is_empty() {
        return Ok(events);
    }
    let ids = grants.iter().map(|(id, _)| *id);
    let rows = quota_grant::Entity::find()
        .filter(quota_grant::Column::Id.is_in(ids))
        .all(tx)
        .await?;
    for grant in rows {
        if let Some(expiry) = grant.expires_at
            && grants.contains(&(grant.id, expiry))
        {
            events.push(super::sweep::panel_event(
                "quota_grant_expired",
                json!({"grant_id":grant.id, "workspace_id":grant.workspace_id, "deadline_unix":expiry.timestamp()}),
                now,
            ));
        }
    }
    Ok(events)
}
