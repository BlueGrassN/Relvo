//! Current delivery status of a node's complete signed view.
use std::collections::HashMap;

use crate::entity::{node, node_snapshot_view as view, route_node_status as status};
use crate::error::ApiError;
use crate::hub::{Hub, NodeSnapshot, SentBaseline, seams::INACTIVE_NOTICE, stages::ExpectedReport};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait, QueryFilter,
    QuerySelect,
    sea_query::{LockBehavior, LockType},
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryHealth {
    Offline,
    Pending,
    Failed,
    Applied,
}

impl Hub {
    /// Read the current session's delivery result, including the listener
    /// recheck after a reconnect. No rules or credentials leave the hub.
    pub async fn delivery_health(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
    ) -> Result<DeliveryHealth, ApiError> {
        let Some(slot) = self.slot(id).filter(|s| !s.tx.is_closed()) else {
            return Ok(DeliveryHealth::Offline);
        };
        // Never wait for a session writer while holding another node's DB lock.
        let Ok(_guard) = self.push_lock(id).try_lock_owned() else {
            return Ok(DeliveryHealth::Pending);
        };
        if slot.resumed.get().is_none() {
            return Ok(DeliveryHealth::Pending);
        }
        let mut current = node::Entity::find_by_id(id)
            .filter(node::Column::Status.ne("revoked"))
            .select_only()
            .column(node::Column::ConfigVersion);
        let mut signed = view::Entity::find_by_id(id);
        if txn.get_database_backend() == DbBackend::Postgres {
            // A writer can be updating this node as part of a larger set.
            // Treat contended rows as unverified instead of waiting with
            // the session lock or taking multi-node locks out of order.
            current = current.lock_with_behavior(LockType::Share, LockBehavior::SkipLocked);
            signed = signed.lock_with_behavior(LockType::Share, LockBehavior::SkipLocked);
        }
        let Some(version) = current.into_tuple::<i64>().one(txn).await? else {
            return Ok(DeliveryHealth::Pending);
        };
        let Some(view) = signed.one(txn).await? else {
            return Ok(DeliveryHealth::Pending);
        };
        if version != view.version {
            return Ok(DeliveryHealth::Pending);
        }
        let rows = status::current()
            .filter(status::Column::NodeId.eq(id))
            .filter(status::Column::State.ne(status::WITHDRAWN))
            .all(txn)
            .await?;
        if slot.tx.is_closed() || self.slot(id).is_none_or(|s| !s.tx.same_channel(&slot.tx)) {
            return Ok(DeliveryHealth::Offline);
        }
        let Some(sent) = self.sent.get(&id) else {
            return Ok(DeliveryHealth::Pending);
        };
        if u64::try_from(view.version).ok() != Some(sent.snapshot.config_version)
            || !sent.retry_status.is_empty()
        {
            return Ok(DeliveryHealth::Pending);
        }
        let confirmed = delivery_confirmed(id, &sent, view.confirmed_hash.as_deref());
        Ok(classify(
            &sent.snapshot,
            view.version,
            rows,
            confirmed && !view.status_pending,
        ))
    }
}

fn delivery_confirmed(id: Uuid, sent: &SentBaseline, stored: Option<&[u8]>) -> bool {
    // Nodes without rules have no per-rule reports. Otherwise the status
    // transaction stores a node-bound confirmation of both the resulting
    // full view and the last wire image, including after a delta.
    sent.snapshot.rules.is_empty()
        || (sent.confirmed
            && stored
                == Some(
                    sent.snapshot
                        .confirmation(id, &sent.expected_hash)
                        .hash
                        .as_slice(),
                ))
}

fn classify(
    snap: &NodeSnapshot,
    version: i64,
    rows: Vec<status::Model>,
    confirmed: bool,
) -> DeliveryHealth {
    if rows
        .iter()
        .any(|row| row.reported_version == version && row.state == "failed")
    {
        return DeliveryHealth::Failed;
    }
    if !confirmed || rows.len() != snap.rules.len() {
        return DeliveryHealth::Pending;
    }
    let mut evidence: HashMap<_, _> = rows.into_iter().map(|r| (r.route_id, r)).collect();
    for rule in &snap.rules {
        let Some(row) = rule
            .rule_id
            .parse::<Uuid>()
            .ok()
            .and_then(|id| evidence.remove(&id))
        else {
            return DeliveryHealth::Pending;
        };
        let matches = match ExpectedReport::for_rule(rule) {
            ExpectedReport::Active(port) => {
                row.state == "synced"
                    && row.last_error.is_empty()
                    && row.applied_version == version
                    && row.actual_listen_port.map_or(Ok(0), u32::try_from) == Ok(port)
            }
            ExpectedReport::Inactive => {
                row.state == "pending"
                    && row.last_error == INACTIVE_NOTICE
                    && row.actual_listen_port.is_none()
                    && (0..version).contains(&row.applied_version)
            }
            ExpectedReport::Other => false,
        };
        if !matches || rule.version != snap.config_version || row.reported_version != version {
            return DeliveryHealth::Pending;
        }
    }
    DeliveryHealth::Applied
}

#[cfg(test)]
mod tests;
