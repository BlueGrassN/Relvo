//! Node-group CRUD persistence (membership lives in `membership`).
//! Multi-row writes run in one transaction together with
//! affected-node version bumps.

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    IntoActiveModel, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

use super::NodeGroupService;
use super::invalidation::invalidate;
use super::validate::{validate_bps, validate_group_public_addrs, validate_member_weight};
use crate::dto::{
    NodeGroupCreateRequest, NodeGroupMemberDto, NodeGroupResponse, NodeGroupUpdateRequest,
    PageQuery, PageResponse,
};
use crate::entity::{node_group, node_group_member, route};
use crate::error::{ApiError, ErrorCode};
use crate::services::node::validate::{
    group_billing_direction_from_str, group_billing_direction_to_str,
    group_multiplier_mode_from_str, group_multiplier_mode_to_str, group_role_from_str,
    group_role_to_str, validate_name, validation_failed,
};
use crate::services::quota::{begin_immediate, with_params};

fn group_not_found(id: Uuid) -> ApiError {
    let mut err = ApiError::not_found("node group not found");
    err.params.insert("group_id".to_string(), id.to_string());
    err
}

pub(super) fn node_not_found(id: Uuid) -> ApiError {
    let mut err = ApiError::not_found("node not found");
    err.params.insert("node_id".to_string(), id.to_string());
    err
}

pub(super) fn member_conflict(group_id: Uuid, node_id: Uuid) -> ApiError {
    let mut err = ApiError::new(
        ErrorCode::Conflict,
        "node is already a member of this group",
    );
    err.params
        .insert("group_id".to_string(), group_id.to_string());
    err.params
        .insert("node_id".to_string(), node_id.to_string());
    err
}

fn model_to_response(model: &node_group::Model) -> Result<NodeGroupResponse, ApiError> {
    Ok(NodeGroupResponse {
        id: model.id,
        name: model.name.clone(),
        role: group_role_from_str(&model.role)?,
        public_addrs: model.public_addrs.clone(),
        billing_direction: group_billing_direction_from_str(&model.billing_direction)?,
        multiplier_mode: group_multiplier_mode_from_str(&model.multiplier_mode)?,
        multiplier_bps: model.multiplier_bps,
        overhead_factor_bps: model.overhead_factor_bps,
        allow_private_targets: model.allow_private_targets,
    })
}

pub(super) fn member_to_dto(model: &node_group_member::Model) -> NodeGroupMemberDto {
    NodeGroupMemberDto {
        group_id: model.group_id,
        node_id: model.node_id,
        weight: model.weight,
        priority: model.priority,
        is_backup: model.is_backup,
    }
}

pub(super) async fn group_exists<C>(conn: &C, group_id: Uuid) -> Result<node_group::Model, ApiError>
where
    C: ConnectionTrait,
{
    node_group::Entity::find_by_id(group_id)
        .one(conn)
        .await?
        .ok_or_else(|| group_not_found(group_id))
}

/// PostgreSQL membership replacement must serialize even while the group
/// has no member rows to lock. SQLite has already acquired BEGIN IMMEDIATE.
pub(super) async fn lock_group(
    txn: &DatabaseTransaction,
    group_id: Uuid,
) -> Result<node_group::Model, ApiError> {
    let query = node_group::Entity::find_by_id(group_id);
    let query = if txn.get_database_backend() == DbBackend::Postgres {
        query.lock_exclusive()
    } else {
        query
    };
    query
        .one(txn)
        .await?
        .ok_or_else(|| group_not_found(group_id))
}

pub(super) async fn member_node_ids<C>(conn: &C, group_id: Uuid) -> Result<Vec<Uuid>, ApiError>
where
    C: ConnectionTrait,
{
    let rows = node_group_member::Entity::find()
        .filter(node_group_member::Column::GroupId.eq(group_id))
        .all(conn)
        .await?;
    Ok(rows.iter().map(|row| row.node_id).collect())
}

pub(super) fn validate_member_dto(
    group_id: Uuid,
    dto: &NodeGroupMemberDto,
) -> Result<(), ApiError> {
    if dto.group_id != group_id {
        return Err(validation_failed(
            "group_id",
            "member group_id must match the path group id",
        ));
    }
    validate_member_weight(dto.weight)
}

impl NodeGroupService {
    pub async fn create_group(
        &self,
        req: NodeGroupCreateRequest,
    ) -> Result<NodeGroupResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let response = Self::create_group_in(&txn, req).await?;
        txn.commit().await?;
        self.bump_cluster();
        Ok(response)
    }

    /// Stage the change and dependent version updates. Publish only after commit.
    pub async fn create_group_in(
        txn: &sea_orm::DatabaseTransaction,
        req: NodeGroupCreateRequest,
    ) -> Result<NodeGroupResponse, ApiError> {
        let name = validate_name(&req.name, "name")?;
        validate_bps(
            req.multiplier_bps,
            req.overhead_factor_bps,
            req.confirm_free_rate,
        )?;
        let public_addrs = validate_group_public_addrs(&req.public_addrs)?;
        let model = node_group::Model {
            id: Uuid::new_v4(),
            name,
            role: group_role_to_str(req.role).to_string(),
            public_addrs,
            billing_direction: group_billing_direction_to_str(req.billing_direction).to_string(),
            multiplier_mode: group_multiplier_mode_to_str(req.multiplier_mode).to_string(),
            multiplier_bps: req.multiplier_bps,
            overhead_factor_bps: req.overhead_factor_bps,
            allow_private_targets: req.allow_private_targets,
            source_policy: None,
        };
        let active: node_group::ActiveModel = model.into();
        let inserted = active.insert(txn).await?;

        model_to_response(&inserted)
    }

    pub async fn get_group(&self, id: Uuid) -> Result<NodeGroupResponse, ApiError> {
        let model = group_exists(&self.db, id).await?;
        model_to_response(&model)
    }

    pub async fn list_groups(
        &self,
        page: &PageQuery,
    ) -> Result<PageResponse<NodeGroupResponse>, ApiError> {
        let descending = match page.sort.as_deref() {
            None | Some("name") => false,
            Some("-name") => true,
            Some(other) => {
                return Err(validation_failed(
                    "sort",
                    format!("unsupported sort `{other}` for node groups"),
                ));
            }
        };
        let build = || {
            let mut query = node_group::Entity::find();
            if let Some(q) = page.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query = query.filter(node_group::Column::Name.contains(q));
            }
            query
        };
        let total = build().count(&self.db).await?;
        let mut query = build();
        query = if descending {
            query.order_by_desc(node_group::Column::Name)
        } else {
            query.order_by_asc(node_group::Column::Name)
        };
        let rows = query
            .order_by_asc(node_group::Column::Id)
            .limit(u64::from(page.effective_per_page()))
            .offset(page.offset())
            .all(&self.db)
            .await?;
        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(model_to_response(row)?);
        }
        Ok(PageResponse::new(
            items,
            total,
            page.effective_page(),
            page.effective_per_page(),
        ))
    }

    pub async fn update_group(
        &self,
        id: Uuid,
        req: NodeGroupUpdateRequest,
    ) -> Result<NodeGroupResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let (response, changed) = Self::update_group_in(&txn, id, req).await?;
        txn.commit().await?;
        if changed {
            self.finish_change().await;
        }
        Ok(response)
    }

    /// Stage the change and dependent version updates. Publish only after commit.
    pub async fn update_group_in(
        txn: &sea_orm::DatabaseTransaction,
        id: Uuid,
        req: NodeGroupUpdateRequest,
    ) -> Result<(NodeGroupResponse, bool), ApiError> {
        let is_empty = req.name.is_none()
            && req.role.is_none()
            && req.public_addrs.is_none()
            && req.billing_direction.is_none()
            && req.multiplier_mode.is_none()
            && req.multiplier_bps.is_none()
            && req.overhead_factor_bps.is_none()
            && req.allow_private_targets.is_none();
        if is_empty {
            return Ok((model_to_response(&group_exists(txn, id).await?)?, false));
        }
        let current = lock_group(txn, id).await?;
        let name = match &req.name {
            Some(value) => validate_name(value, "name")?,
            None => current.name.clone(),
        };
        let multiplier_bps = req.multiplier_bps.unwrap_or(current.multiplier_bps);
        let overhead = req
            .overhead_factor_bps
            .unwrap_or(current.overhead_factor_bps);
        validate_bps(
            multiplier_bps,
            overhead,
            req.multiplier_bps.is_none() || req.confirm_free_rate,
        )?;
        let public_addrs = if req.public_addrs.is_some() {
            validate_group_public_addrs(&req.public_addrs)?
        } else {
            current.public_addrs.clone()
        };
        let mut active = current.into_active_model();
        active.name = Set(name);
        if let Some(role) = req.role {
            let role = group_role_to_str(role);
            super::placement::check_role(txn, id, role).await?;
            active.role = Set(role.to_string());
        }
        active.public_addrs = Set(public_addrs);
        if let Some(direction) = req.billing_direction {
            active.billing_direction = Set(group_billing_direction_to_str(direction).to_string());
        }
        if let Some(mode) = req.multiplier_mode {
            active.multiplier_mode = Set(group_multiplier_mode_to_str(mode).to_string());
        }
        active.multiplier_bps = Set(multiplier_bps);
        active.overhead_factor_bps = Set(overhead);
        if let Some(allow) = req.allow_private_targets {
            active.allow_private_targets = Set(allow);
        }
        let updated = active.update(txn).await?;
        // Group configuration changed: bump every member node's
        // version in the same transaction.
        let members = member_node_ids(txn, id).await?;
        invalidate(txn, id, &members, &[], None).await?;
        Ok((model_to_response(&updated)?, true))
    }

    pub async fn delete_group(&self, id: Uuid) -> Result<(), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        Self::delete_group_in(&txn, id).await?;
        txn.commit().await?;
        self.finish_change().await;
        Ok(())
    }

    /// Stage the change and dependent version updates. Publish only after commit.
    pub async fn delete_group_in(
        txn: &sea_orm::DatabaseTransaction,
        id: Uuid,
    ) -> Result<(), ApiError> {
        let _current = lock_group(txn, id).await?;
        if let Some(route_id) = route::Entity::find()
            .select_only()
            .column(route::Column::Id)
            .filter(route::Column::IngressGroupId.eq(id))
            .order_by_asc(route::Column::Id)
            .into_tuple::<Uuid>()
            .one(txn)
            .await?
        {
            return Err(with_params(
                ErrorCode::Conflict,
                "route still references this group",
                [("route_id".into(), route_id.to_string())],
            ));
        }
        let referenced = route::Entity::find()
            .select_only()
            .columns([route::Column::Id, route::Column::HopsJson])
            .into_tuple::<(Uuid, serde_json::Value)>()
            .all(txn)
            .await?;
        for (route_id, hops) in referenced {
            if hops.as_array().is_some_and(|list| {
                list.iter().any(|h| {
                    h["selection"]["group_id"]
                        .as_str()
                        .and_then(|s| s.parse::<Uuid>().ok())
                        == Some(id)
                })
            }) {
                return Err(with_params(
                    ErrorCode::Conflict,
                    "route still references this group",
                    [("route_id".into(), route_id.to_string())],
                ));
            }
        }
        let members = member_node_ids(txn, id).await?;
        node_group_member::Entity::delete_many()
            .filter(node_group_member::Column::GroupId.eq(id))
            .exec(txn)
            .await?;
        invalidate(txn, id, &members, &[], None).await?;
        node_group::Entity::delete_many()
            .filter(node_group::Column::Id.eq(id))
            .exec(txn)
            .await?;
        Ok(())
    }
}
