//! Quota grant CRUD + atomic actions (split from `quota.rs` for size).

use chrono::{Duration, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

use super::model::{grant_response, parse_enum};
use super::{QuotaService, begin_immediate, conflict, map_db, not_found, validation};
use crate::dto::enums::ResetCycle;
use crate::dto::envelope::PageQuery;
use crate::dto::quota::{
    QuotaGrantAdjustRequest, QuotaGrantCreateRequest, QuotaGrantExtendRequest,
    QuotaGrantResetRequest, QuotaGrantResponse,
};
use crate::entity::{quota_grant, quota_policy, workspace};
use crate::error::ApiError;
use crate::services::lifecycle::period::initial_reset_at;

/// Serialize read/modify/write with the billing ledger. SQLite callers
/// already hold the immediate transaction's writer reservation.
async fn locked_grant(txn: &DatabaseTransaction, id: Uuid) -> Result<quota_grant::Model, ApiError> {
    let mut row = quota_grant::Entity::find_by_id(id);
    if txn.get_database_backend() == DbBackend::Postgres {
        row = row.lock_exclusive();
    }
    row.one(txn)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("quota_grant", id))
}

async fn check_reference(
    txn: &DatabaseTransaction,
    workspace_id: Uuid,
    reference: &str,
    except: Option<Uuid>,
) -> Result<(), ApiError> {
    if reference.trim().is_empty() {
        return Err(validation("external_ref", "invalid reference"));
    }
    let mut query = quota_grant::Entity::find()
        .filter(quota_grant::Column::WorkspaceId.eq(workspace_id))
        .filter(quota_grant::Column::ExternalRef.eq(reference));
    if let Some(id) = except {
        query = query.filter(quota_grant::Column::Id.ne(id));
    }
    if query.one(txn).await.map_err(map_db)?.is_some() {
        return Err(conflict("grant external_ref already exists"));
    }
    Ok(())
}

impl QuotaService {
    /// Publish the committed grant to config and event subscribers.
    pub async fn publish_grant(
        &self,
        grant: &QuotaGrantResponse,
        action: &str,
        actor_id: Option<Uuid>,
    ) {
        self.notify(
            "quota.grant_changed",actor_id,
            serde_json::json!({"grant_id":grant.id,"workspace_id":grant.workspace_id,"action":action}),
        ).await;
    }

    pub async fn create_grant(
        &self,
        req: &QuotaGrantCreateRequest,
        actor_id: Option<Uuid>,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let resp = Self::create_grant_in(&txn, req).await?;
        txn.commit().await.map_err(map_db)?;
        self.publish_grant(&resp, "created", actor_id).await;
        Ok(resp)
    }

    /// Stage the operation inside the caller's transaction. Publish after commit.
    pub async fn create_grant_in(
        txn: &DatabaseTransaction,
        req: &QuotaGrantCreateRequest,
    ) -> Result<QuotaGrantResponse, ApiError> {
        if req.total_bytes < 0 {
            return Err(validation("total_bytes", "must be >= 0"));
        }
        if workspace::Entity::find_by_id(req.workspace_id)
            .one(txn)
            .await
            .map_err(map_db)?
            .is_none()
        {
            return Err(not_found("workspace", req.workspace_id));
        }
        let mut query = quota_policy::Entity::find_by_id(req.policy_id);
        if txn.get_database_backend() == DbBackend::Postgres {
            query = query.lock_shared();
        }
        let policy = query
            .one(txn)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("quota_policy", req.policy_id))?;
        super::access::require_writable_policy(txn, req.policy_id).await?;
        if let Some(ext) = &req.external_ref {
            check_reference(txn, req.workspace_id, ext, None).await?;
        }
        let model = quota_grant::ActiveModel {
            id: Set(Uuid::new_v4()),
            workspace_id: Set(req.workspace_id),
            policy_id: Set(req.policy_id),
            total_bytes: Set(req.total_bytes),
            read_only: Set(false),
            used_bytes: Set(0),
            // Derive the reset anchor from the policy cycle (none -> NULL).
            reset_at: Set(initial_reset_at(
                parse_enum(&policy.reset_cycle, "reset_cycle", policy.id)?,
                Utc::now(),
            )),
            expires_at: Set(req.expires_at),
            external_ref: Set(req.external_ref.clone()),
            metadata: Set(req.metadata.clone()),
        }
        .insert(txn)
        .await
        .map_err(map_db)?;
        Ok(grant_response(&model))
    }

    /// Change only the caller-owned attribution fields of a manual allocation.
    pub async fn edit_grant_in(
        txn: &DatabaseTransaction,
        id: Uuid,
        external_ref: Option<Option<String>>,
        metadata: Option<Option<serde_json::Value>>,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let model = locked_grant(txn, id).await?;
        super::access::require_writable_grant(&model)?;
        let workspace_id = model.workspace_id;
        let mut record: quota_grant::ActiveModel = model.into();
        if let Some(reference) = external_ref {
            if let Some(value) = &reference {
                check_reference(txn, workspace_id, value, Some(id)).await?;
            }
            record.external_ref = Set(reference);
        }
        if let Some(extra) = metadata {
            record.metadata = Set(extra);
        }
        Ok(grant_response(&record.update(txn).await.map_err(map_db)?))
    }

    pub async fn get_grant(&self, id: Uuid) -> Result<QuotaGrantResponse, ApiError> {
        let model = quota_grant::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("quota_grant", id))?;
        Ok(grant_response(&model))
    }

    pub async fn list_grants(
        &self,
        workspace_id: Option<Uuid>,
        page: &PageQuery,
    ) -> Result<(Vec<QuotaGrantResponse>, u64), ApiError> {
        let mut query = quota_grant::Entity::find();
        if let Some(ws) = workspace_id {
            query = query.filter(quota_grant::Column::WorkspaceId.eq(ws));
        }
        let total = query.clone().count(&self.db).await.map_err(map_db)?;
        let rows = query
            .order_by_asc(quota_grant::Column::Id)
            .offset(page.offset())
            .limit(u64::from(page.effective_per_page()))
            .all(&self.db)
            .await
            .map_err(map_db)?;
        Ok((rows.iter().map(grant_response).collect(), total))
    }

    pub async fn delete_grant(&self, id: Uuid, actor_id: Option<Uuid>) -> Result<(), ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let resp = Self::delete_grant_in(&txn, id).await?;
        txn.commit().await.map_err(map_db)?;
        self.publish_grant(&resp, "deleted", actor_id).await;
        Ok(())
    }

    /// Stage the operation inside the caller's transaction. Publish after commit.
    pub async fn delete_grant_in(
        txn: &DatabaseTransaction,
        id: Uuid,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let existing = locked_grant(txn, id).await?;
        super::access::require_writable_grant(&existing)?;
        quota_grant::Entity::delete_by_id(id)
            .exec(txn)
            .await
            .map_err(map_db)?;
        Ok(grant_response(&existing))
    }

    /// Atomic balance adjustment inside one transaction; the resulting
    /// `used_bytes` must stay `>= 0` (overage above `total_bytes` is
    /// recorded for billing cutoff). Only the floor is guarded here.
    pub async fn adjust_grant(
        &self,
        id: Uuid,
        req: &QuotaGrantAdjustRequest,
        actor_id: Option<Uuid>,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let resp = Self::adjust_grant_in(&txn, id, req).await?;
        txn.commit().await.map_err(map_db)?;
        self.publish_grant(&resp, "adjusted", actor_id).await;
        Ok(resp)
    }

    /// Stage the operation inside the caller's transaction. Publish after commit.
    pub async fn adjust_grant_in(
        txn: &DatabaseTransaction,
        id: Uuid,
        req: &QuotaGrantAdjustRequest,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let model = locked_grant(txn, id).await?;
        super::access::require_writable_grant(&model)?;
        let new_used = model
            .used_bytes
            .checked_add(req.delta_bytes)
            .ok_or_else(|| validation("delta_bytes", "overflow"))?;
        if new_used < 0 {
            return Err(validation(
                "delta_bytes",
                "used_bytes would become negative",
            ));
        }
        let mut active: quota_grant::ActiveModel = model.into();
        active.used_bytes = Set(new_used);
        let updated = active.update(txn).await.map_err(map_db)?;
        Ok(grant_response(&updated))
    }

    pub async fn extend_grant(
        &self,
        id: Uuid,
        req: &QuotaGrantExtendRequest,
        actor_id: Option<Uuid>,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let resp = Self::extend_grant_in(&txn, id, req).await?;
        txn.commit().await.map_err(map_db)?;
        self.publish_grant(&resp, "extended", actor_id).await;
        Ok(resp)
    }

    /// Stage the operation inside the caller's transaction. Publish after commit.
    pub async fn extend_grant_in(
        txn: &DatabaseTransaction,
        id: Uuid,
        req: &QuotaGrantExtendRequest,
    ) -> Result<QuotaGrantResponse, ApiError> {
        if req.extend_days.is_some() && req.expires_at.is_some() {
            return Err(validation(
                "extend_days",
                "set only one of extend_days/expires_at",
            ));
        }
        if req.extend_days.is_none() && req.expires_at.is_none() {
            return Err(validation(
                "extend_days",
                "extend_days or expires_at is required",
            ));
        }
        if let Some(days) = req.extend_days
            && days <= 0
        {
            return Err(validation("extend_days", "must be > 0"));
        }
        let model = locked_grant(txn, id).await?;
        super::access::require_writable_grant(&model)?;
        let new_expiry = if let Some(exp) = req.expires_at {
            Some(exp)
        } else {
            let days = i64::from(req.extend_days.unwrap_or_default());
            let now = Utc::now();
            let base = model.expires_at.unwrap_or(now).max(now);
            Some(
                Duration::try_days(days)
                    .and_then(|duration| base.checked_add_signed(duration))
                    .ok_or_else(|| validation("extend_days", "expiry overflow"))?,
            )
        };
        let mut active: quota_grant::ActiveModel = model.into();
        active.expires_at = Set(new_expiry);
        let updated = active.update(txn).await.map_err(map_db)?;
        Ok(grant_response(&updated))
    }

    /// Manual counter reset. The next anchor is recomputed with the
    /// lifecycle period math (`initial_reset_at`): monthly advances
    /// by a calendar month, rolling by 30 days, `none` clears the
    /// anchor — no `now + 30d` approximation for monthly.
    pub async fn reset_grant(
        &self,
        id: Uuid,
        _req: &QuotaGrantResetRequest,
        actor_id: Option<Uuid>,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let resp = Self::reset_grant_in(&txn, id).await?;
        if let Some(bus) = &self.event_bus {
            let event =
                crate::services::lifecycle::rollover::grant_reset(id, resp.reset_at, Utc::now());
            bus.stage(&txn, &event).await?;
        }
        txn.commit().await.map_err(map_db)?;
        self.publish_grant(&resp, "reset", actor_id).await;
        Ok(resp)
    }

    /// Stage the operation inside the caller's transaction. Publish after commit.
    pub async fn reset_grant_in(
        txn: &DatabaseTransaction,
        id: Uuid,
    ) -> Result<QuotaGrantResponse, ApiError> {
        let model = locked_grant(txn, id).await?;
        super::access::require_writable_grant(&model)?;
        let policy = quota_policy::Entity::find_by_id(model.policy_id)
            .one(txn)
            .await
            .map_err(map_db)?;
        let policy = policy.ok_or_else(|| {
            ApiError::internal(format!("missing quota policy {}", model.policy_id))
        })?;
        let cycle: ResetCycle = parse_enum(&policy.reset_cycle, "reset_cycle", policy.id)?;
        let updated = crate::services::lifecycle::rollover::reset_grant_manually(
            txn,
            &model,
            cycle,
            Utc::now(),
        )
        .await
        .map_err(map_db)?;
        Ok(grant_response(&updated))
    }
}
