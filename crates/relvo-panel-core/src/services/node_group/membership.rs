//! Group membership mutations. Every write runs in one transaction
//! together with the affected nodes' `config_version` bumps
//! (union of old and new members for replace-all).

use std::collections::HashSet;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

use super::NodeGroupService;
use super::crud::{
    group_exists, lock_group, member_conflict, member_to_dto, node_not_found, validate_member_dto,
};
use super::invalidation::invalidate;
use crate::dto::{NodeGroupMemberDto, NodeGroupMembersRequest};
use crate::entity::{node, node_group_member};
use crate::error::ApiError;
use crate::services::node::validate::validation_failed;
use crate::services::quota::begin_immediate;
use crate::services::route::ports::check_membership;

impl NodeGroupService {
    pub async fn add_member(
        &self,
        group_id: Uuid,
        dto: NodeGroupMemberDto,
    ) -> Result<NodeGroupMemberDto, ApiError> {
        validate_member_dto(group_id, &dto)?;
        let txn = begin_immediate(&self.db).await?;
        let _group = lock_group(&txn, group_id).await?;
        let mut query = node::Entity::find_by_id(dto.node_id);
        if txn.get_database_backend() == DbBackend::Postgres {
            query = query.lock_exclusive();
        }
        let member = query
            .one(&txn)
            .await?
            .ok_or_else(|| node_not_found(dto.node_id))?;
        let existing = node_group_member::Entity::find_by_id((group_id, dto.node_id))
            .one(&txn)
            .await?;
        if existing.is_some() {
            return Err(member_conflict(group_id, dto.node_id));
        }
        let inserted = node_group_member::ActiveModel {
            group_id: Set(group_id),
            node_id: Set(dto.node_id),
            weight: Set(dto.weight),
            priority: Set(dto.priority),
            is_backup: Set(dto.is_backup),
        }
        .insert(&txn)
        .await
        .map_err(|err: DbErr| {
            if err.to_string().contains("UNIQUE") {
                member_conflict(group_id, dto.node_id)
            } else {
                ApiError::from(err)
            }
        })?;
        check_membership(&txn, group_id, &[member]).await?;
        invalidate(&txn, group_id, &[dto.node_id], &[]).await?;
        txn.commit().await?;
        self.finish_change().await;
        Ok(member_to_dto(&inserted))
    }

    pub async fn remove_member(&self, group_id: Uuid, node_id: Uuid) -> Result<(), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let _group = lock_group(&txn, group_id).await?;
        let result = node_group_member::Entity::delete_many()
            .filter(node_group_member::Column::GroupId.eq(group_id))
            .filter(node_group_member::Column::NodeId.eq(node_id))
            .exec(&txn)
            .await?;
        if result.rows_affected == 0 {
            let mut err = ApiError::not_found("node group member not found");
            err.params
                .insert("group_id".to_string(), group_id.to_string());
            err.params
                .insert("node_id".to_string(), node_id.to_string());
            return Err(err);
        }
        check_membership(&txn, group_id, &[]).await?;
        invalidate(&txn, group_id, &[node_id], &[node_id]).await?;
        txn.commit().await?;
        self.finish_change().await;
        Ok(())
    }

    pub async fn replace_members(
        &self,
        group_id: Uuid,
        req: NodeGroupMembersRequest,
    ) -> Result<Vec<NodeGroupMemberDto>, ApiError> {
        let mut seen: HashSet<Uuid> = HashSet::new();
        for dto in &req.members {
            validate_member_dto(group_id, dto)?;
            if !seen.insert(dto.node_id) {
                return Err(validation_failed(
                    "members",
                    format!("duplicate member node_id {}", dto.node_id),
                ));
            }
        }
        let txn = begin_immediate(&self.db).await?;
        let _group = lock_group(&txn, group_id).await?;
        let proposed = if req.members.is_empty() {
            Vec::new()
        } else {
            let wanted: Vec<Uuid> = req.members.iter().map(|dto| dto.node_id).collect();
            let mut query = node::Entity::find()
                .filter(node::Column::Id.is_in(wanted.clone()))
                .order_by_asc(node::Column::Id);
            if txn.get_database_backend() == DbBackend::Postgres {
                query = query.lock_exclusive();
            }
            let found = query.all(&txn).await?;
            if found.len() != wanted.len() {
                let known: HashSet<Uuid> = found.iter().map(|row| row.id).collect();
                let missing = wanted
                    .iter()
                    .find(|nid| !known.contains(nid))
                    .copied()
                    .unwrap_or(wanted[0]);
                return Err(node_not_found(missing));
            }
            found
        };
        let old = node_group_member::Entity::find()
            .filter(node_group_member::Column::GroupId.eq(group_id))
            .all(&txn)
            .await?;
        let old_shape: std::collections::BTreeSet<_> = old
            .iter()
            .map(|m| (m.node_id, m.weight, m.priority, m.is_backup))
            .collect();
        if old_shape
            == req
                .members
                .iter()
                .map(|m| (m.node_id, m.weight, m.priority, m.is_backup))
                .collect()
        {
            let mut out = req.members;
            out.sort_by_key(|m| (m.priority, std::cmp::Reverse(m.weight), m.node_id));
            txn.commit().await?;
            return Ok(out);
        }
        let old_members: Vec<_> = old.iter().map(|m| m.node_id).collect();
        node_group_member::Entity::delete_many()
            .filter(node_group_member::Column::GroupId.eq(group_id))
            .exec(&txn)
            .await?;
        if !req.members.is_empty() {
            let models: Vec<node_group_member::ActiveModel> = req
                .members
                .iter()
                .map(|dto| node_group_member::ActiveModel {
                    group_id: Set(group_id),
                    node_id: Set(dto.node_id),
                    weight: Set(dto.weight),
                    priority: Set(dto.priority),
                    is_backup: Set(dto.is_backup),
                })
                .collect();
            node_group_member::Entity::insert_many(models)
                .exec(&txn)
                .await?;
        }
        let removed: Vec<_> = old_members
            .iter()
            .copied()
            .filter(|id| !seen.contains(id))
            .collect();
        let mut affected = old_members;
        affected.extend(req.members.iter().map(|dto| dto.node_id));
        check_membership(&txn, group_id, &proposed).await?;
        invalidate(&txn, group_id, &affected, &removed).await?;
        txn.commit().await?;
        self.finish_change().await;
        let mut out: Vec<NodeGroupMemberDto> = req.members.clone();
        out.sort_by_key(|dto| (dto.priority, std::cmp::Reverse(dto.weight), dto.node_id));
        Ok(out)
    }

    pub async fn list_members(&self, group_id: Uuid) -> Result<Vec<NodeGroupMemberDto>, ApiError> {
        let _group = group_exists(&self.db, group_id).await?;
        let rows = node_group_member::Entity::find()
            .filter(node_group_member::Column::GroupId.eq(group_id))
            .order_by_asc(node_group_member::Column::Priority)
            .order_by_desc(node_group_member::Column::Weight)
            .order_by_asc(node_group_member::Column::NodeId)
            .all(&self.db)
            .await?;
        Ok(rows.iter().map(member_to_dto).collect())
    }
}
