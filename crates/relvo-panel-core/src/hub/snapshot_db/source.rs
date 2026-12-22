//! Apply the session's UDP negotiation before revision assignment.
use super::super::seams::SnapshotSource;
use super::{Audience, DbSnapshotSource, GrantSource, NodeSnapshot, Projection};
use crate::dto::route_parts::HopDto;
use crate::entity::{node_group_member, route, route_node_status};
use crate::{error::ApiError, services::quota::map_db, state::AssignedStreams};
use async_trait::async_trait;
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, ExprTrait, QueryFilter, QuerySelect,
    sea_query::Expr,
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
    const UNSUPPORTED: &str = "agent did not negotiate relvo.udp-mux.v1";
    for batch in ids.chunks(256) {
        route_node_status::Entity::update_many()
            .col_expr(C::ActualListenPort, Expr::val(None::<i32>))
            .col_expr(C::State, Expr::val("failed"))
            .col_expr(C::LastError, Expr::val(UNSUPPORTED))
            .col_expr(C::UpdatedAt, Expr::val(chrono::Utc::now()))
            .filter(C::NodeId.eq(node))
            .filter(C::RouteId.is_in(batch.iter().copied()))
            .filter(
                C::State
                    .ne("failed")
                    .or(C::LastError.ne(UNSUPPORTED))
                    .or(C::ActualListenPort.is_not_null()),
            )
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
            .into_tuple::<Uuid>()
            .all(txn)
            .await
            .map_err(map_db)?;
        Ok(routes
            .into_iter()
            .filter_map(|(id, pin, group, hops)| {
                let ingress = pin.map_or_else(|| groups.contains(&group), |pinned| pinned == node);
                (ingress
                    || hops_of(hops)
                        .iter()
                        .any(|hop| hop.includes(node, |g| groups.contains(&g))))
                .then_some(id)
            })
            .collect())
    }
}

#[async_trait]
impl SnapshotSource for DbSnapshotSource {
    async fn acknowledge_withdrawals(
        &self,
        tx: &DatabaseTransaction,
        node: Uuid,
        version: i64,
        ids: &[Uuid],
    ) -> Result<HashSet<Uuid>, ApiError> {
        match self.flow.get() {
            Some(provider) => {
                provider
                    .acknowledge_withdrawals(tx, node, version, ids)
                    .await
            }
            None => Ok(HashSet::new()),
        }
    }

    async fn rate_owners(
        &self,
        ids: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, Uuid>, ApiError> {
        let mut owners = std::collections::HashMap::new();
        for chunk in ids.chunks(512) {
            owners.extend(
                route::Entity::find()
                    .select_only()
                    .columns([route::Column::Id, route::Column::WorkspaceId])
                    .filter(route::Column::Id.is_in(chunk.iter().copied()))
                    .into_tuple::<(Uuid, Uuid)>()
                    .all(&self.db)
                    .await
                    .map_err(map_db)?,
            );
        }
        Ok(owners)
    }

    fn set_inspection_source(
        &self,
        source: Arc<dyn crate::hub::inspection::InspectionSource>,
    ) -> Result<(), &'static str> {
        self.inspection
            .set(source)
            .map_err(|_| "inspection source already installed")
    }

    fn set_flow_coordinator(
        &self,
        source: Arc<dyn crate::hub::flow::FlowCoordinator>,
    ) -> Result<(), &'static str> {
        self.flow
            .set(source)
            .map_err(|_| "flow coordinator already installed")
    }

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

    fn assigned_streams(&self) -> AssignedStreams {
        self.streams.get().copied().unwrap_or_default()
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
        self.build(
            node_id,
            Audience::Session {
                udp_mux,
                live: None,
            },
        )
        .await
    }

    async fn project_live(
        &self,
        node_id: Uuid,
        hub: &crate::hub::Hub,
        udp_mux: bool,
    ) -> Result<Projection, ApiError> {
        if hub.cluster_epoch != self.epoch() {
            return Err(ApiError::internal("snapshot source epoch mismatch"));
        }
        self.build(
            node_id,
            Audience::Session {
                udp_mux,
                live: Some(hub),
            },
        )
        .await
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
        crate::services::route::helpers::extend_members(
            &self.db,
            &hops_of(model.hops_json),
            &mut nodes,
        )
        .await?;
        Ok(nodes)
    }
}
