//! Read-only grants can be issued by an external authority. Its stateless
//! adapter resolves policy without turning caller metadata into permissions.

use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use super::{conflict, map_db, not_found, quota_exceeded};
use crate::entity::{quota_grant, quota_policy};
use crate::error::ApiError;

pub type Grant = (quota_grant::Model, Option<quota_policy::Model>);

pub trait ReadOnlyPolicy: Sync {
    /// Select a grant from the supplied workspace and optionally tighten its cap.
    fn resolve(
        &self,
        grants: &[Grant],
        now: DateTime<Utc>,
    ) -> Result<(Uuid, Option<i32>), ApiError>;
    fn is_unmetered(&self, grant: &quota_grant::Model) -> bool;
}

static POLICY: OnceLock<&'static dyn ReadOnlyPolicy> = OnceLock::new();

#[must_use]
pub fn install(policy: &'static dyn ReadOnlyPolicy) -> bool {
    std::ptr::eq(*POLICY.get_or_init(|| policy), policy)
}

pub(crate) fn is_unmetered(grant: &quota_grant::Model) -> bool {
    grant.read_only
        && POLICY
            .get()
            .is_some_and(|provider| provider.is_unmetered(grant))
}

pub(super) fn require_writable_grant(grant: &quota_grant::Model) -> Result<(), ApiError> {
    if grant.read_only {
        return Err(conflict("grant is read-only"));
    }
    Ok(())
}

pub(super) async fn require_writable_policy<C: ConnectionTrait>(
    db: &C,
    policy_id: Uuid,
) -> Result<(), ApiError> {
    if quota_grant::Entity::find()
        .filter(quota_grant::Column::PolicyId.eq(policy_id))
        .filter(quota_grant::Column::ReadOnly.eq(true))
        .one(db)
        .await
        .map_err(map_db)?
        .is_some()
    {
        return Err(conflict("policy is read-only"));
    }
    Ok(())
}

/// Only a stored route with an explicit continuation decision may reuse its
/// group restrictions after the last available byte. Admission is unchanged.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(crate) enum PolicyUse {
    #[default]
    Admission,
    ContinuedRoute,
}

pub(super) fn effective(
    grants: &[Grant],
    now: DateTime<Utc>,
    purpose: PolicyUse,
) -> Result<(&quota_grant::Model, &quota_policy::Model, Option<i32>), ApiError> {
    let denied = || quota_exceeded("active_grant", 0, 0, 1);
    let mut live = grants
        .iter()
        .filter(|(grant, _)| grant.expires_at.is_none_or(|end| end > now));
    if !live.clone().any(|(grant, _)| {
        purpose == PolicyUse::ContinuedRoute || grant.used_bytes < grant.total_bytes
    }) {
        return Err(denied());
    }
    let ((grant, policy), cap) = if live.clone().any(|(grant, _)| grant.read_only) {
        let (id, cap) = POLICY.get().ok_or_else(denied)?.resolve(grants, now)?;
        let item = grants
            .iter()
            .find(|(grant, _)| grant.id == id)
            .ok_or_else(denied)?;
        (item, cap)
    } else {
        (live.next().ok_or_else(denied)?, None)
    };
    if purpose == PolicyUse::ContinuedRoute && grant.expires_at.is_some_and(|t| t <= now) {
        return Err(denied());
    }
    let policy = policy
        .as_ref()
        .ok_or_else(|| not_found("quota_policy", grant.policy_id))?;
    Ok((grant, policy, cap))
}
