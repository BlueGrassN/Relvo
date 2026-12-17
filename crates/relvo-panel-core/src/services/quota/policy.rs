//! Quota policy CRUD (split from `quota.rs` for size).

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, Select, Set,
    sea_query::{Expr, ExprTrait, Query},
};
use uuid::Uuid;

use super::model::{enum_str, policy_response};
use super::{QuotaService, begin_immediate, conflict, map_db, not_found, validation};
use crate::dto::envelope::PageQuery;
use crate::dto::quota::{QuotaPolicyCreateRequest, QuotaPolicyResponse, QuotaPolicyUpdateRequest};
use crate::entity::{node_group, quota_grant, quota_policy};
use crate::error::ApiError;

/// Scope the SQL query itself, including count, pagination and lookup by ID.
/// IN avoids duplicate policies when several grants use the same policy.
fn policies_for(workspace: Option<Uuid>) -> Select<quota_policy::Entity> {
    let policies = quota_policy::Entity::find();
    let Some(workspace) = workspace else {
        return policies;
    };
    policies.filter(
        quota_policy::Column::Id.in_subquery(
            Query::select()
                .column(quota_grant::Column::PolicyId)
                .from(quota_grant::Entity)
                .and_where(quota_grant::Column::WorkspaceId.eq(workspace))
                .to_owned(),
        ),
    )
}

impl QuotaService {
    async fn check_groups_exist<C: ConnectionTrait>(
        conn: &C,
        ids: &[Uuid],
        field: &str,
    ) -> Result<(), ApiError> {
        if ids.is_empty() {
            return Ok(());
        }
        let found = node_group::Entity::find()
            .filter(node_group::Column::Id.is_in(ids.iter().copied()))
            .all(conn)
            .await
            .map_err(map_db)?;
        if found.len() != ids.len() {
            let missing = ids
                .iter()
                .find(|id| !found.iter().any(|g| &g.id == *id))
                .copied()
                .unwrap_or_default();
            let _ = field;
            return Err(not_found("node_group", missing));
        }
        Ok(())
    }

    fn validate_policy_values(
        name: &str,
        traffic_limit_bytes: i64,
        max_rules: i32,
        max_ports: i32,
    ) -> Result<(), ApiError> {
        if name.trim().is_empty() {
            return Err(validation("name", "name must not be empty"));
        }
        if traffic_limit_bytes < 0 {
            return Err(validation("traffic_limit_bytes", "must be >= 0"));
        }
        if max_rules < 0 {
            return Err(validation("max_rules", "must be >= 0"));
        }
        if max_ports < 0 {
            return Err(validation("max_ports", "must be >= 0"));
        }
        Ok(())
    }

    pub async fn create_policy(
        &self,
        req: &QuotaPolicyCreateRequest,
        actor_id: Option<Uuid>,
    ) -> Result<QuotaPolicyResponse, ApiError> {
        Self::validate_policy_values(
            &req.name,
            req.traffic_limit_bytes,
            req.max_rules,
            req.max_ports,
        )?;
        Self::check_groups_exist(
            &self.db,
            &req.allowed_ingress_group_ids,
            "allowed_ingress_group_ids",
        )
        .await?;
        Self::check_groups_exist(
            &self.db,
            &req.allowed_egress_group_ids,
            "allowed_egress_group_ids",
        )
        .await?;
        let model = quota_policy::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(req.name.clone()),
            traffic_limit_bytes: Set(req.traffic_limit_bytes),
            max_rules: Set(req.max_rules),
            max_ports: Set(req.max_ports),
            allowed_ingress_group_ids: Set(serde_json::to_value(&req.allowed_ingress_group_ids)
                .map_err(|e| ApiError::internal(e.to_string()))?),
            allowed_egress_group_ids: Set(serde_json::to_value(&req.allowed_egress_group_ids)
                .map_err(|e| ApiError::internal(e.to_string()))?),
            allow_direct: Set(req.allow_direct),
            allow_udp: Set(req.allow_udp),
            reset_cycle: Set(enum_str(&req.reset_cycle)?),
            cutoff_mode: Set(req.cutoff_mode),
        }
        .insert(&self.db)
        .await
        .map_err(map_db)?;
        let resp = policy_response(&model)?;
        self.notify(
            "quota.policy_changed",
            actor_id,
            serde_json::json!({"policy_id": model.id, "action": "created"}),
        )
        .await;
        Ok(resp)
    }

    pub async fn get_policy(&self, id: Uuid) -> Result<QuotaPolicyResponse, ApiError> {
        self.get_policy_for(id, None).await
    }

    pub(crate) async fn get_policy_for(
        &self,
        id: Uuid,
        workspace: Option<Uuid>,
    ) -> Result<QuotaPolicyResponse, ApiError> {
        let model = policies_for(workspace)
            .filter(quota_policy::Column::Id.eq(id))
            .one(&self.db)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("quota_policy", id))?;
        policy_response(&model)
    }

    pub async fn list_policies(
        &self,
        page: &PageQuery,
    ) -> Result<(Vec<QuotaPolicyResponse>, u64), ApiError> {
        self.list_policies_for(page, None).await
    }

    pub(crate) async fn list_policies_for(
        &self,
        page: &PageQuery,
        workspace: Option<Uuid>,
    ) -> Result<(Vec<QuotaPolicyResponse>, u64), ApiError> {
        // Issuer policies are private to their grant. Exclude them before
        // count and offset so the reusable policy picker never offers an
        // unassignable policy. Existing references still resolve by ID.
        use quota_grant::Column as G;
        let private = Query::select()
            .column(G::PolicyId)
            .from(quota_grant::Entity)
            .and_where(Expr::col(G::Id).eq(Expr::col(G::PolicyId)))
            .and_where(G::ExternalRef.starts_with(super::supplemental::PREFIX))
            .to_owned();
        let mut query =
            policies_for(workspace).filter(quota_policy::Column::Id.not_in_subquery(private));
        if let Some(q) = &page.q {
            query = query.filter(quota_policy::Column::Name.contains(q.as_str()));
        }
        let total = query.clone().count(&self.db).await.map_err(map_db)?;
        let rows = query
            .order_by_asc(quota_policy::Column::Id)
            .offset(page.offset())
            .limit(u64::from(page.effective_per_page()))
            .all(&self.db)
            .await
            .map_err(map_db)?;
        Ok((
            rows.iter().map(policy_response).collect::<Result<_, _>>()?,
            total,
        ))
    }

    pub async fn update_policy(
        &self,
        id: Uuid,
        req: &QuotaPolicyUpdateRequest,
        actor_id: Option<Uuid>,
    ) -> Result<QuotaPolicyResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        super::supplemental::require_manual_policy(&txn, id).await?;
        // Validate the resulting policy while holding the row lock.
        let mut query = quota_policy::Entity::find_by_id(id);
        if txn.get_database_backend() == DbBackend::Postgres {
            query = query.lock_exclusive();
        }
        let model = query
            .one(&txn)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("quota_policy", id))?;
        Self::validate_policy_values(
            req.name.as_deref().unwrap_or(&model.name),
            req.traffic_limit_bytes.unwrap_or(model.traffic_limit_bytes),
            req.max_rules.unwrap_or(model.max_rules),
            req.max_ports.unwrap_or(model.max_ports),
        )?;
        if let Some(ids) = &req.allowed_ingress_group_ids {
            Self::check_groups_exist(&txn, ids, "allowed_ingress_group_ids").await?;
        }
        if let Some(ids) = &req.allowed_egress_group_ids {
            Self::check_groups_exist(&txn, ids, "allowed_egress_group_ids").await?;
        }
        let current = policy_response(&model)?;
        let cycle_change = req
            .reset_cycle
            .filter(|cycle| *cycle != current.reset_cycle);
        let mut active: quota_policy::ActiveModel = model.into();
        if let Some(v) = &req.name {
            active.name = Set(v.clone());
        }
        if let Some(v) = req.traffic_limit_bytes {
            active.traffic_limit_bytes = Set(v);
        }
        if let Some(v) = req.max_rules {
            active.max_rules = Set(v);
        }
        if let Some(v) = req.max_ports {
            active.max_ports = Set(v);
        }
        if let Some(v) = &req.allowed_ingress_group_ids {
            active.allowed_ingress_group_ids =
                Set(serde_json::to_value(v).map_err(|e| ApiError::internal(e.to_string()))?);
        }
        if let Some(v) = &req.allowed_egress_group_ids {
            active.allowed_egress_group_ids =
                Set(serde_json::to_value(v).map_err(|e| ApiError::internal(e.to_string()))?);
        }
        if let Some(v) = req.allow_direct {
            active.allow_direct = Set(v);
        }
        if let Some(v) = req.allow_udp {
            active.allow_udp = Set(v);
        }
        if let Some(v) = req.reset_cycle {
            active.reset_cycle = Set(enum_str(&v)?);
        }
        if let Some(v) = req.cutoff_mode {
            active.cutoff_mode = Set(v);
        }
        let updated = active.update(&txn).await.map_err(map_db)?;
        if let Some(cycle) = cycle_change {
            restart_grant_cycle(&txn, id, cycle).await?;
        }
        let resp = policy_response(&updated)?;
        txn.commit().await.map_err(map_db)?;
        self.notify(
            "quota.policy_changed",
            actor_id,
            serde_json::json!({"policy_id": id, "action": "updated"}),
        )
        .await;
        Ok(resp)
    }

    pub async fn delete_policy(&self, id: Uuid, actor_id: Option<Uuid>) -> Result<(), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let _ = quota_policy::Entity::find_by_id(id)
            .one(&txn)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("quota_policy", id))?;
        let grants = quota_grant::Entity::find()
            .filter(quota_grant::Column::PolicyId.eq(id))
            .count(&txn)
            .await
            .map_err(map_db)?;
        if grants > 0 {
            return Err(conflict("quota policy is referenced by grants"));
        }
        quota_policy::Entity::delete_by_id(id)
            .exec(&txn)
            .await
            .map_err(map_db)?;
        txn.commit().await.map_err(map_db)?;
        self.notify(
            "quota.policy_changed",
            actor_id,
            serde_json::json!({"policy_id": id, "action": "deleted"}),
        )
        .await;
        Ok(())
    }
}

/// A new term starts at the policy change. Changing the cadence never
/// refunds consumed bytes, even when an old anchor is already overdue.
async fn restart_grant_cycle(
    txn: &sea_orm::DatabaseTransaction,
    policy_id: Uuid,
    cycle: crate::dto::enums::ResetCycle,
) -> Result<(), ApiError> {
    let anchor = crate::services::lifecycle::period::initial_reset_at(cycle, chrono::Utc::now());
    quota_grant::Entity::update_many()
        .col_expr(quota_grant::Column::ResetAt, Expr::val(anchor))
        .filter(quota_grant::Column::PolicyId.eq(policy_id))
        .exec(txn)
        .await
        .map_err(map_db)?;
    Ok(())
}
