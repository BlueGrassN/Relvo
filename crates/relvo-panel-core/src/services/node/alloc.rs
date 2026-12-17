//! Port allocation for nodes and node groups. Pure range math lives
//! in [`super::ports`]; this module only loads pools (batched `IN`
//! queries) and applies the ephemeral cut.

use std::collections::HashSet;
use std::ops::RangeInclusive;

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use super::NodeService;
use super::crud::invalid;
use super::ports;
use crate::entity::{node, node_group, node_group_member};
use crate::error::ApiError;

impl NodeService {
    /// First allocatable port (effective pool minus ephemeral range).
    pub async fn allocate_port(&self, id: Uuid) -> Result<u16, ApiError> {
        self.allocate_port_with_ephemeral(id, &ports::system_ephemeral_range())
            .await
    }

    pub async fn allocate_port_with_ephemeral(
        &self,
        id: Uuid,
        ephemeral: &RangeInclusive<u16>,
    ) -> Result<u16, ApiError> {
        let model = self.get_node_model(id).await?;
        let pool = super::managed::business_pool(&model)?;
        ports::first_available(&pool, ephemeral)
            .ok_or_else(|| ports::pool_exhausted_error("node port pool"))
    }

    /// Allocate a port present in the effective pool of *every* member
    /// node of *every* listed group (strict intersection), minus the
    /// ephemeral range. Group/node loads are batched `IN` queries.
    pub async fn allocate_port_for_groups(
        &self,
        group_ids: &[Uuid],
        ephemeral: &RangeInclusive<u16>,
    ) -> Result<u16, ApiError> {
        if group_ids.is_empty() {
            return Err(invalid("group_ids", "at least one group id is required"));
        }
        let mut distinct: Vec<Uuid> = group_ids.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let groups = node_group::Entity::find()
            .filter(node_group::Column::Id.is_in(distinct.clone()))
            .all(&self.db)
            .await?;
        if groups.len() != distinct.len() {
            let known: HashSet<Uuid> = groups.iter().map(|g| g.id).collect();
            let missing = distinct
                .iter()
                .find(|gid| !known.contains(gid))
                .copied()
                .unwrap_or(distinct[0]);
            let mut err = ApiError::not_found("node group not found");
            err.params
                .insert("group_id".to_string(), missing.to_string());
            return Err(err);
        }
        let members = node_group_member::Entity::find()
            .filter(node_group_member::Column::GroupId.is_in(distinct.clone()))
            .all(&self.db)
            .await?;
        let mut node_id_set = HashSet::new();
        let mut per_group: Vec<HashSet<Uuid>> = distinct.iter().map(|_| HashSet::new()).collect();
        for member in &members {
            node_id_set.insert(member.node_id);
            if let Some(pos) = distinct.iter().position(|gid| *gid == member.group_id) {
                per_group[pos].insert(member.node_id);
            }
        }
        if per_group.iter().any(HashSet::is_empty) {
            return Err(ports::pool_exhausted_error("empty node group"));
        }
        let node_ids: Vec<Uuid> = node_id_set.into_iter().collect();
        let nodes = node::Entity::find()
            .filter(node::Column::Id.is_in(node_ids))
            .all(&self.db)
            .await?;
        let mut pools = Vec::with_capacity(nodes.len());
        for model in &nodes {
            pools.push(super::managed::business_pool(model)?);
        }
        let intersection = ports::intersect_many(&pools);
        ports::first_available(&intersection, ephemeral)
            .ok_or_else(|| ports::pool_exhausted_error("group port pool intersection"))
    }
}
