//! A supplemental allocation contributes bytes to the normal waterfall and
//! can only tighten route counts. Its private policy must never replace the
//! workspace operator's network permissions. Public CRUD cannot mint, reuse,
//! edit or delete the pair. A caller-supplied metadata object alone has no
//! effect on policy selection.
use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, EntityTrait};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{conflict, map_db, quota_exceeded};
use crate::entity::{quota_grant, quota_policy};
use crate::error::ApiError;

pub(super) const PREFIX: &str = "relvo:quota:v1:";

#[must_use]
pub fn reference(id: Uuid) -> String {
    format!("{PREFIX}{id}")
}

/// Ordinary policy caps use zero for unlimited. A supplemental ceiling can
/// also explicitly prohibit new rules, so retain the optional value here.
#[must_use]
pub fn constraints(display_name: &str, max_rules: Option<i32>, unlimited_traffic: bool) -> Value {
    json!({"display_name": display_name, "max_rules": max_rules, "unlimited_traffic": unlimited_traffic})
}

pub(super) fn is_managed(grant: &quota_grant::Model) -> bool {
    grant
        .external_ref
        .as_deref()
        .is_some_and(|id| id == reference(grant.id))
}

pub(super) fn require_manual_grant(grant: &quota_grant::Model) -> Result<(), ApiError> {
    if is_managed(grant) {
        return Err(conflict("allocation is managed by its issuer"));
    }
    Ok(())
}

pub(super) async fn require_manual_policy<C: ConnectionTrait>(
    db: &C,
    policy_id: Uuid,
) -> Result<(), ApiError> {
    if let Some(grant) = quota_grant::Entity::find_by_id(policy_id)
        .one(db)
        .await
        .map_err(map_db)?
    {
        require_manual_grant(&grant)?;
    }
    Ok(())
}

type Grant = (quota_grant::Model, Option<quota_policy::Model>);

/// Validate the complete private policy before reading or renewing it.
/// A malformed pairing is never treated as an unrestricted allocation.
pub fn rule_ceiling(
    grant: &quota_grant::Model,
    policy: &quota_policy::Model,
) -> Result<Option<i32>, ApiError> {
    let invalid = || quota_exceeded("allocation", 0, 0, 1);
    let Some(value) = grant.metadata.as_ref().and_then(|m| m.get("max_rules")) else {
        return Err(invalid());
    };
    let cap = serde_json::from_value::<Option<i32>>(value.clone()).map_err(|_| invalid())?;
    let unlimited = grant
        .metadata
        .as_ref()
        .and_then(|m| m.get("unlimited_traffic"))
        .and_then(Value::as_bool)
        .ok_or_else(invalid)?;
    if (unlimited && (grant.total_bytes != i64::MAX || policy.traffic_limit_bytes != i64::MAX))
        || policy.id != grant.id
        || grant.policy_id != grant.id
        || grant.used_bytes < 0
        || grant.total_bytes < grant.used_bytes
        || policy.traffic_limit_bytes < 0
        || policy.reset_cycle != "none"
        || policy.cutoff_mode != crate::dto::enums::CutoffMode::HardCut
        || grant.external_ref.as_ref() != Some(&reference(grant.id))
        || grant.expires_at.is_none()
        || grant.reset_at.is_some()
        || cap.is_some_and(|n| n < 0)
        || policy.max_rules != cap.unwrap_or_default()
        || policy.max_ports != 0
        || !policy.allow_udp
        || !policy.allow_direct
        || policy.allowed_ingress_group_ids != json!([])
        || policy.allowed_egress_group_ids != json!([])
    {
        return Err(invalid());
    }
    Ok(cap)
}

/// Grants are sorted by expiry, null last. Keep the normal choice among
/// operator grants. During a top-up outlasting all of them, the last
/// operator policy remains an upper bound on network rights.
pub(super) fn effective(
    grants: &[Grant],
    now: DateTime<Utc>,
) -> Result<(&quota_grant::Model, &quota_policy::Model, Option<i32>), ApiError> {
    let mut active = None;
    let mut previous = None;
    let mut supplement = None;
    let mut limit: Option<i32> = None;
    let mut capacity = false;
    for item @ (grant, policy) in grants {
        let managed = is_managed(grant);
        if grant.expires_at.is_some_and(|end| end <= now) {
            if !managed {
                previous = Some(item);
            }
            continue;
        }
        capacity |= grant.used_bytes < grant.total_bytes;
        if managed {
            let policy = policy
                .as_ref()
                .ok_or_else(|| super::not_found("quota_policy", grant.policy_id))?;
            if let Some(value) = rule_ceiling(grant, policy)? {
                limit = Some(limit.map_or(value, |old| old.min(value)));
            }
            supplement.get_or_insert(item);
        } else {
            active.get_or_insert(item);
        }
    }
    if !capacity {
        return Err(quota_exceeded("active_grant", 0, 0, 1));
    }
    let (grant, policy) = active
        .or(previous)
        .or(supplement)
        .ok_or_else(|| quota_exceeded("active_grant", 0, 0, 1))?;
    let policy = policy
        .as_ref()
        .ok_or_else(|| super::not_found("quota_policy", grant.policy_id))?;
    Ok((grant, policy, limit))
}
