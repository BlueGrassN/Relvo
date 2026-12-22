//! Quota DTO mapping helpers (extracted from `quota.rs` for size).

use serde_json::Value;
use uuid::Uuid;

use crate::dto::quota::{QuotaGrantResponse, QuotaPolicyResponse};
use crate::entity::{quota_grant, quota_policy};
use crate::error::ApiError;

pub(crate) fn uuid_list(value: &Value, field: &str, id: Uuid) -> Result<Vec<Uuid>, ApiError> {
    serde_json::from_value(value.clone())
        .map_err(|_| ApiError::internal(format!("invalid stored {field} for quota policy {id}")))
}

pub(crate) fn enum_str<T: serde::Serialize>(value: &T) -> Result<String, ApiError> {
    match serde_json::to_value(value) {
        Ok(Value::String(name)) => Ok(name),
        _ => Err(ApiError::internal("cannot encode stored enum")),
    }
}

pub(crate) fn parse_enum<T>(raw: &str, field: &str, id: Uuid) -> Result<T, ApiError>
where
    T: serde::de::DeserializeOwned,
{
    serde_json::from_value(Value::String(raw.to_owned()))
        .map_err(|_| ApiError::internal(format!("invalid stored {field} for {id}")))
}

pub(crate) fn policy_response(
    model: &quota_policy::Model,
) -> Result<QuotaPolicyResponse, ApiError> {
    Ok(QuotaPolicyResponse {
        id: model.id,
        name: model.name.clone(),
        traffic_limit_bytes: model.traffic_limit_bytes,
        max_rules: model.max_rules,
        max_ports: model.max_ports,
        allowed_ingress_group_ids: uuid_list(
            &model.allowed_ingress_group_ids,
            "allowed_ingress_group_ids",
            model.id,
        )?,
        allowed_egress_group_ids: uuid_list(
            &model.allowed_egress_group_ids,
            "allowed_egress_group_ids",
            model.id,
        )?,
        allow_direct: model.allow_direct,
        allow_udp: model.allow_udp,
        reset_cycle: parse_enum(&model.reset_cycle, "reset_cycle", model.id)?,
        cutoff_mode: model.cutoff_mode,
    })
}

#[must_use]
pub fn grant_response(model: &quota_grant::Model) -> QuotaGrantResponse {
    QuotaGrantResponse {
        id: model.id,
        workspace_id: model.workspace_id,
        policy_id: model.policy_id,
        total_bytes: model.total_bytes,
        used_bytes: model.used_bytes,
        read_only: model.read_only,
        reset_at: model.reset_at,
        expires_at: model.expires_at,
        external_ref: model.external_ref.clone(),
        metadata: model.metadata.clone(),
    }
}
