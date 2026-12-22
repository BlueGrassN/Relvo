//! Workspace and quota DTOs (consumer: `routes/quotas.rs`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::{CutoffMode, ResetCycle, WorkspaceKind};

/// Workspace creation body, blueprint §5 `WORKSPACE`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceCreateRequest {
    pub kind: WorkspaceKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Workspace update body: every field optional (`kind` is immutable).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Workspace view, blueprint §5 `WORKSPACE`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceResponse {
    pub id: Uuid,
    pub kind: WorkspaceKind,
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Quota policy creation body, blueprint §5 `QUOTA_POLICY`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaPolicyCreateRequest {
    pub name: String,
    pub traffic_limit_bytes: i64,
    pub max_rules: i32,
    pub max_ports: i32,
    #[serde(default)]
    pub allowed_ingress_group_ids: Vec<Uuid>,
    #[serde(default)]
    pub allowed_egress_group_ids: Vec<Uuid>,
    #[serde(default)]
    pub allow_direct: bool,
    #[serde(default)]
    pub allow_udp: bool,
    #[serde(default)]
    pub reset_cycle: ResetCycle,
    #[serde(default)]
    pub cutoff_mode: CutoffMode,
}

/// Quota policy update body: every field optional.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaPolicyUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_limit_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rules: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ports: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_ingress_group_ids: Option<Vec<Uuid>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_egress_group_ids: Option<Vec<Uuid>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_direct: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_udp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_cycle: Option<ResetCycle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff_mode: Option<CutoffMode>,
}

/// Quota policy view, blueprint §5 `QUOTA_POLICY`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaPolicyResponse {
    pub id: Uuid,
    pub name: String,
    pub traffic_limit_bytes: i64,
    pub max_rules: i32,
    pub max_ports: i32,
    pub allowed_ingress_group_ids: Vec<Uuid>,
    pub allowed_egress_group_ids: Vec<Uuid>,
    pub allow_direct: bool,
    pub allow_udp: bool,
    pub reset_cycle: ResetCycle,
    pub cutoff_mode: CutoffMode,
}

/// Quota grant creation body, blueprint §5 `QUOTA_GRANT`
/// (`used_bytes` / `reset_at` are server-managed).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaGrantCreateRequest {
    pub workspace_id: Uuid,
    pub policy_id: Uuid,
    pub total_bytes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Quota grant view, blueprint §5 `QUOTA_GRANT`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaGrantResponse {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub policy_id: Uuid,
    pub total_bytes: i64,
    pub used_bytes: i64,
    /// Only the issuing service can modify this grant or reuse its policy.
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Atomic grant balance adjustment. `[INFERENCE]` shape, frozen here.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaGrantAdjustRequest {
    pub delta_bytes: i64,
}

/// Grant expiry extension. `[INFERENCE]` shape, frozen here.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaGrantExtendRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extend_days: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Grant counter reset body: empty.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaGrantResetRequest {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_round_trip() {
        let ws = WorkspaceResponse {
            id: Uuid::nil(),
            kind: WorkspaceKind::Team,
            name: "team".to_string(),
            status: "active".to_string(),
            external_ref: None,
            metadata: None,
        };
        let json = serde_json::to_string(&ws).expect("ser");
        assert!(json.contains("\"kind\":\"team\""), "{json}");
        let back: WorkspaceResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.kind, WorkspaceKind::Team);
    }

    #[test]
    fn workspace_create_rejects_unknown() {
        assert!(
            serde_json::from_str::<WorkspaceCreateRequest>(
                r#"{"kind":"personal","name":"x","tenant_id":"y"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn quota_policy_create_defaults() {
        let req: QuotaPolicyCreateRequest = serde_json::from_str(
            r#"{"name":"p","traffic_limit_bytes":1000,"max_rules":10,"max_ports":20}"#,
        )
        .expect("de");
        assert_eq!(req.reset_cycle, ResetCycle::None);
        assert_eq!(req.cutoff_mode, CutoffMode::HardCut);
        assert_eq!(req.allowed_ingress_group_ids.len(), 0);
    }

    #[test]
    fn quota_policy_response_round_trip() {
        let policy = QuotaPolicyResponse {
            id: Uuid::nil(),
            name: "p".to_string(),
            traffic_limit_bytes: 1000,
            max_rules: 10,
            max_ports: 20,
            allowed_ingress_group_ids: Vec::new(),
            allowed_egress_group_ids: Vec::new(),
            allow_direct: true,
            allow_udp: false,
            reset_cycle: ResetCycle::Monthly,
            cutoff_mode: CutoffMode::GracefulDrain,
        };
        let json = serde_json::to_string(&policy).expect("ser");
        assert!(json.contains("\"reset_cycle\":\"monthly\""), "{json}");
        assert!(
            json.contains("\"cutoff_mode\":\"graceful_drain\""),
            "{json}"
        );
        let back: QuotaPolicyResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.traffic_limit_bytes, 1000);
    }

    #[test]
    fn quota_grant_round_trip_and_actions() {
        let grant = QuotaGrantResponse {
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            policy_id: Uuid::nil(),
            total_bytes: 5000,
            used_bytes: 100,
            read_only: true,
            reset_at: None,
            expires_at: None,
            external_ref: None,
            metadata: None,
        };
        let back: QuotaGrantResponse =
            serde_json::from_str(&serde_json::to_string(&grant).expect("ser")).expect("de");
        assert_eq!(back.used_bytes, 100);
        assert!(back.read_only);
        assert!(
            serde_json::from_value::<QuotaGrantCreateRequest>(serde_json::json!({
                "workspace_id": grant.workspace_id,
                "policy_id": grant.policy_id,
                "total_bytes": 10,
                "read_only": true
            }))
            .is_err()
        );

        let adj: QuotaGrantAdjustRequest =
            serde_json::from_str(r#"{"delta_bytes":-50}"#).expect("de");
        assert_eq!(adj.delta_bytes, -50);
        assert!(serde_json::from_str::<QuotaGrantAdjustRequest>(r#"{"delta":1}"#).is_err());

        let ext: QuotaGrantExtendRequest =
            serde_json::from_str(r#"{"extend_days":7}"#).expect("de");
        assert_eq!(ext.extend_days, Some(7));

        let reset: QuotaGrantResetRequest = serde_json::from_str("{}").expect("de");
        let _ = reset;
        assert!(serde_json::from_str::<QuotaGrantResetRequest>(r#"{"force":true}"#).is_err());
    }
}
