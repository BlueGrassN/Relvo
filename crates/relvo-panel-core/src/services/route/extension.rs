//! Registration is local to one panel. The default service accepts only
//! native paths. Extensions can read placement in the caller's transaction
//! but cannot write to it or bypass signed recipient checks.
use async_trait::async_trait;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use uuid::Uuid;

use super::model::RouteInput;
use crate::{
    dto::HopDto,
    entity::{node, node_group, node_group_member},
    error::ApiError,
};

/// A writer must pin referenced groups before reading their members. A
/// snapshot instead reads from one repeatable view while holding a node
/// lock, so it must not then wait for a membership writer's group lock.
pub(crate) async fn lock_groups<C: ConnectionTrait>(
    db: &C,
    groups: impl IntoIterator<Item = Uuid>,
) -> Result<(), ApiError> {
    if db.get_database_backend() == DbBackend::Postgres {
        let groups = groups
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if !groups.is_empty() {
            node_group::Entity::find()
                .select_only()
                .column(node_group::Column::Id)
                .filter(node_group::Column::Id.is_in(groups))
                .order_by_asc(node_group::Column::Id)
                .lock_shared()
                .into_tuple::<Uuid>()
                .all(db)
                .await?;
        }
    }
    Ok(())
}

#[async_trait]
pub trait RouteInventory: Sync {
    async fn node(&self, id: Uuid) -> Result<Option<node::Model>, ApiError>;
    async fn group(
        &self,
        id: Uuid,
    ) -> Result<
        Option<(
            node_group::Model,
            Vec<(node_group_member::Model, node::Model)>,
        )>,
        ApiError,
    >;
    async fn memberships(
        &self,
        id: Uuid,
    ) -> Result<Vec<(node_group_member::Model, Option<node_group::Model>)>, ApiError>;
}

#[async_trait]
impl<C: ConnectionTrait> RouteInventory for C {
    async fn group(
        &self,
        id: Uuid,
    ) -> Result<
        Option<(
            node_group::Model,
            Vec<(node_group_member::Model, node::Model)>,
        )>,
        ApiError,
    > {
        let Some(group) = node_group::Entity::find_by_id(id).one(self).await? else {
            return Ok(None);
        };
        let rows = node_group_member::Entity::find()
            .filter(node_group_member::Column::GroupId.eq(id))
            .order_by_asc(node_group_member::Column::NodeId)
            .find_also_related(node::Entity)
            .all(self)
            .await?;
        let members = rows
            .into_iter()
            .map(|(member, node)| {
                node.map(|n| (member, n))
                    .ok_or_else(|| ApiError::internal("missing member node"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Some((group, members)))
    }

    async fn node(&self, id: Uuid) -> Result<Option<node::Model>, ApiError> {
        Ok(node::Entity::find_by_id(id).one(self).await?)
    }
    async fn memberships(
        &self,
        id: Uuid,
    ) -> Result<Vec<(node_group_member::Model, Option<node_group::Model>)>, ApiError> {
        Ok(node_group_member::Entity::find()
            .find_also_related(node_group::Entity)
            .filter(node_group_member::Column::NodeId.eq(id))
            .all(self)
            .await?)
    }
}

pub type BindReady = fn(&[u8], &dyn Fn(Uuid) -> bool) -> Result<Vec<u8>, &'static str>;

/// Approved members and opaque data for one outbound edge. The core signs
/// all edges into the common digest, and sends only the adjacent one.
pub struct PathStage {
    pub members: Vec<HopDto>,
    pub bind_ready: BindReady,
    pub name: &'static str,
    pub payload: Vec<u8>,
}

pub struct PathPlan {
    pub stages: Vec<PathStage>,
    /// Candidates sharing this group represent a single chargeable leg.
    pub shared_egress_group: Option<Uuid>,
    pub payload: Vec<u8>,
}

pub struct HopExtension {
    /// None binds the marker to the recipient rule, Some to a local hop.
    pub index: Option<usize>,
    pub name: &'static str,
    pub payload: Vec<u8>,
}

#[async_trait]
pub trait PathPolicy: Send + Sync {
    fn supports(&self, scheme: &str) -> bool;

    /// Replace just the group reference on a provider-owned final hop.
    /// Normal authorization will recompile its placement before any write.
    fn retarget_group(&self, hop: &mut HopDto, group: Uuid) -> Result<(), ApiError>;

    /// Validate the referenced group in isolation. Another empty group on
    /// this route must not prevent the operator from restoring this one.
    async fn check_members(
        &self,
        inventory: &dyn RouteInventory,
        input: &RouteInput,
        group: Uuid,
    ) -> Result<(), ApiError>;

    /// Check both writes and snapshot reads using current node records.
    async fn authorize(
        &self,
        inventory: &dyn RouteInventory,
        input: &mut RouteInput,
    ) -> Result<PathPlan, ApiError>;

    /// Produce an ordinary local path plus optional signed extension data.
    /// The caller separately checks the final assignment and group policy.
    fn project(
        &self,
        input: &mut RouteInput,
        plan: PathPlan,
        recipient: Uuid,
        eligible_exit: &dyn Fn(&HopDto) -> bool,
    ) -> Result<Option<HopExtension>, ApiError>;
}
