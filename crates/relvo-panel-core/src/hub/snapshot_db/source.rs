//! Apply the session's UDP negotiation before revision assignment.
use super::super::seams::SnapshotSource;
use super::{Audience, DbSnapshotSource, GrantSource, NodeSnapshot, Projection};
use crate::dto::route_parts::HopDto;
use crate::entity::{node_group_member, route, route_node_status};
use crate::{error::ApiError, services::quota::map_db, state::AssignedStreams};
use async_trait::async_trait;
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect, sea_query::Expr,
};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

/// Do not leave a successful route status behind when a replacement
/// session cannot receive its previous UDP assignment.
pub(super) async fn record_unsupported(
    db: &DatabaseTransaction,
    node: Uuid,
    ids: &[Uuid],
) -> Result<(), ApiError> {
    use route_node_status::Column as C;
    for batch in ids.chunks(256) {
        route_node_status::Entity::update_many()
            .col_expr(C::State, Expr::val("failed"))
            .col_expr(
                C::LastError,
                Expr::val("agent did not negotiate relvo.udp-mux.v1"),
            )
            .col_expr(C::UpdatedAt, Expr::val(chrono::Utc::now()))
            .filter(C::NodeId.eq(node))
            .filter(C::RouteId.is_in(batch.iter().copied()))
            .exec(db)
            .await
            .map_err(map_db)?;
    }
    Ok(())
}

fn hops_of(hops: serde_json::Value) -> Vec<HopDto> {
    serde_json::from_value(hops).unwrap_or_default()
}

/// Same affected-node set as `nodes_for_route`, projected onto a single
/// authenticated node. Hold the status transaction through the write.
impl DbSnapshotSource {
    pub(in crate::hub) async fn bound_routes(
        txn: &DatabaseTransaction,
        node: Uuid,
        ids: &[Uuid],
    ) -> Result<HashSet<Uuid>, ApiError> {
        use node_group_member::Column as Member;
        use route::Column as R;
        let routes = route::Entity::find()
            .select_only()
            .columns([
                R::Id,
                R::PinnedIngressNodeId,
                R::IngressGroupId,
                R::HopsJson,
            ])
            .filter(R::Id.is_in(ids.iter().copied()))
            .into_tuple::<(Uuid, Option<Uuid>, Uuid, serde_json::Value)>()
            .all(txn)
            .await
            .map_err(map_db)?;
        let groups = node_group_member::Entity::find()
            .select_only()
            .column(Member::GroupId)
            .filter(Member::NodeId.eq(node))
            .filter(Member::GroupId.is_in(routes.iter().map(|row| row.2)))
            .into_tuple::<Uuid>()
            .all(txn)
            .await
            .map_err(map_db)?;
        Ok(routes
            .into_iter()
            .filter_map(|(id, pin, group, hops)| {
                let ingress = pin.map_or_else(|| groups.contains(&group), |pinned| pinned == node);
                (ingress || hops_of(hops).iter().any(|hop| hop.node_id == node)).then_some(id)
            })
            .collect())
    }
}

#[async_trait]
impl SnapshotSource for DbSnapshotSource {
    fn set_assigned_streams(&self, streams: AssignedStreams) -> Result<(), &'static str> {
        self.streams
            .set(streams)
            .map_err(|_| "assigned streams already installed")
    }

    fn set_grant_source(&self, source: Arc<dyn GrantSource>) -> Result<(), &'static str> {
        self.grants
            .set(source)
            .map_err(|_| "grant source already installed")
    }

    fn grants_enabled(&self) -> bool {
        self.grants.get().is_some()
    }

    async fn preview(&self, node_id: Uuid) -> Result<NodeSnapshot, ApiError> {
        Ok(self.build(node_id, Audience::DirectPreview).await?.snapshot)
    }

    async fn project(
        &self,
        node_id: Uuid,
        epoch: &str,
        udp_mux: bool,
    ) -> Result<Projection, ApiError> {
        if epoch != self.epoch() {
            return Err(ApiError::internal("snapshot source epoch mismatch"));
        }
        self.build(node_id, Audience::Session { udp_mux }).await
    }

    async fn nodes_for_route(&self, route_id: Uuid) -> Result<Vec<Uuid>, ApiError> {
        let Some(model) = route::Entity::find_by_id(route_id)
            .one(&self.db)
            .await
            .map_err(map_db)?
        else {
            return Ok(Vec::new());
        };
        let mut nodes: Vec<Uuid> = Vec::new();
        let push = |id: Uuid, nodes: &mut Vec<Uuid>| {
            if id != Uuid::nil() && !nodes.contains(&id) {
                nodes.push(id);
            }
        };
        if let Some(pinned) = model.pinned_ingress_node_id {
            push(pinned, &mut nodes);
        } else {
            let members = node_group_member::Entity::find()
                .filter(node_group_member::Column::GroupId.eq(model.ingress_group_id))
                .all(&self.db)
                .await
                .map_err(map_db)?;
            for member in members {
                push(member.node_id, &mut nodes);
            }
        }
        for hop in hops_of(model.hops_json) {
            push(hop.node_id, &mut nodes);
        }
        Ok(nodes)
    }
}
