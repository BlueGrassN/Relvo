//! Endpoint derivation helpers: egress endpoint for
//! `switch_egress`, and the derived ingress group for a pinned-only
//! `switch_ingress` (same membership query/order as
//! `validate::resolve_ingress`: memberships in DB order, then their
//! groups in DB order, first `ingress|hybrid` wins).

use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::dto::{
    ops::{BatchOpKind, BatchOpsRequest},
    route::HopDto,
};
use crate::entity::{node, node_group, node_group_member};
use crate::error::ApiError;
use crate::services::{
    quota::{map_db, not_found, validation},
    route::{endpoint::tls_address, streams},
};
use crate::state::AssignedStreams;

/// First ingress/hybrid group the pinned node belongs to, resolved
/// once in the handler and passed to both validation and apply.
pub(super) async fn resolve_derived_group(
    db: &DatabaseConnection,
    pinned_node_id: Uuid,
) -> Option<Uuid> {
    let members = node_group_member::Entity::find()
        .filter(node_group_member::Column::NodeId.eq(pinned_node_id))
        .all(db)
        .await
        .ok()?;
    if members.is_empty() {
        return None;
    }
    let ids: Vec<Uuid> = members.iter().map(|m| m.group_id).collect();
    let groups = node_group::Entity::find()
        .filter(node_group::Column::Id.is_in(ids))
        .all(db)
        .await
        .ok()?;
    groups
        .iter()
        .find(|g| matches!(g.role.as_str(), "ingress" | "hybrid"))
        .map(|g| g.id)
}

/// One target per transaction. Each forward rule resolves its own transport.
pub(super) struct Egress {
    pub(super) id: Uuid,
    tunnel: serde_json::Value,
    streams: AssignedStreams,
}

impl Egress {
    pub(super) async fn load(
        txn: &DatabaseTransaction,
        req: &BatchOpsRequest,
        streams: AssignedStreams,
    ) -> Result<Option<Self>, ApiError> {
        if req.op != BatchOpKind::SwitchEgress {
            return Ok(None);
        }
        let id = req
            .params
            .egress_node_id
            .ok_or_else(|| validation("params.egress_node_id", "required"))?;
        let node = node::Entity::find_by_id(id)
            .one(txn)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("node", id))?;
        Ok(Some(Self {
            id,
            tunnel: node.tunnel_endpoint,
            streams,
        }))
    }

    pub(super) fn assign(&self, hop: &mut HopDto, explicit: Option<&str>) -> Result<(), ApiError> {
        if self.id != hop.node_id && !hop.pinned_spki_sha256.is_empty() {
            return Err(validation(
                "hops.pinned_spki_sha256",
                "edit a pinned hop individually before switching nodes",
            ));
        }
        let assigned = streams::extension(hop);
        hop.endpoint = explicit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                if assigned {
                    self.streams.listener(&self.tunnel, &hop.scheme)
                } else {
                    tls_address(&self.tunnel)
                }
            })
            .ok_or_else(|| {
                validation(
                    "params.egress_endpoint",
                    "new egress needs a matching listener",
                )
            })?;
        if assigned || self.id != hop.node_id {
            // Never carry the old node's certificate name to a different
            // exit. normalize() derives it after the node ID is replaced.
            hop.server_name.clear();
        }
        Ok(())
    }
}
