//! Ops DTOs: batch operations on existing routes,
//! announcements, and the public status page.
//!
//! ## Wire format
//! - Batch ops: `POST /api/v1/routes/batch-ops` with
//!   `{ mode, op, route_ids, params }`. `atomic` applies all items
//!   in one transaction and fails the whole request on the first
//!   denial/validation error with nothing applied (no rows, version
//!   bumps, or events); `best_effort` returns per-item results with
//!   typed `ApiErrorBody` errors. `set_sort_order` takes its
//!   per-route values from `params.sort_orders` (drag-and-drop map).
//! - Bandwidth fields on `set_rate_limit` are double-`Option`:
//!   absent = unchanged, explicit `null` = clear to `NULL`, a value
//!   sets it, just like an individual route edit.
//! - Announcements: `workspace_id` absent/`null` on create = global.
//!   On update every field is optional and absent = unchanged;
//!   `workspace_id`/`expires_at` are double-`Option` so an explicit
//!   `null` clears them (global / never-expires).
//! - Public status: sanitized DTO with counts plus per-node
//!   name/status/updated only (see `routes/status_page.rs`).

use std::fmt;
use std::marker::PhantomData;

use chrono::{DateTime, Utc};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Deserialize a double-`Option` clearable field: absent (handled by
/// `#[serde(default)]`) = outer `None` (unchanged), explicit `null`
/// = `Some(None)` (clear), a value = `Some(Some(v))` (set). Plain
/// derived `Option<Option<T>>` cannot distinguish null from absent.
#[allow(clippy::option_option)] // three states: absent / clear / set
pub(super) fn de_opt_opt<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct OptOpt<T>(PhantomData<T>);
    impl<'de, T> Visitor<'de> for OptOpt<T>
    where
        T: Deserialize<'de>,
    {
        type Value = Option<Option<T>>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an optional value or null")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Some(None))
        }
        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Some(None))
        }
        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            T::deserialize(deserializer).map(Some).map(Some)
        }
    }
    deserializer.deserialize_option(OptOpt(PhantomData))
}

use super::enums::BatchMode;
use super::route_parts::TargetDto;
use crate::error::ApiErrorBody;

/// Hard cap on routes per batch-ops request (after dedupe).
pub const MAX_BATCH_OP_ROUTES: usize = 500;
/// Max announcement title length (chars).
pub const MAX_ANNOUNCEMENT_TITLE_LEN: usize = 200;
/// Max announcement body length (chars).
pub const MAX_ANNOUNCEMENT_BODY_LEN: usize = 10_000;

/// One batch operation kind applied to every selected route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BatchOpKind {
    ReplaceTarget,
    SwitchIngress,
    SwitchEgress,
    SetTags,
    SetSortOrder,
    Suspend,
    Resume,
    SetRateLimit,
}

/// Per-route drag-and-drop sort value (`set_sort_order`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SortOrderItem {
    pub route_id: Uuid,
    pub sort_order: i32,
}

/// Shared operation parameters; only the fields relevant to `op` are
/// read, unknown keys are rejected (`deny_unknown_fields`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchOpParams {
    /// `replace_target`: the new (single, community) target pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<TargetDto>>,
    /// `switch_ingress`: new ingress group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_group_id: Option<Uuid>,
    /// `switch_ingress`: new pinned ingress node (must be a member of
    /// the ingress group after the switch; absent = clear pin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ingress_node_id: Option<Uuid>,
    /// `switch_egress`: restrict the new fixed node to this group. A registered
    /// path provider may also accept just a group for a provider-owned exit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_group_id: Option<Uuid>,
    /// `switch_egress`: new last-hop node (must sit in an
    /// egress/hybrid group; direct routes are rejected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_node_id: Option<Uuid>,
    /// Optional `host:port` or WebSocket `host:port/path` for every selected
    /// forward egress. Otherwise use a registered listener of the same scheme.
    /// CDN endpoints require an explicit address. Edit policy-managed, pinned
    /// and dedicated exits on the individual rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_endpoint: Option<String>,
    /// `set_rate_limit`: absent = unchanged, `null` = clear,
    /// value = set (must be >= 0).
    #[serde(
        default,
        deserialize_with = "de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub bandwidth_up_bps: Option<Option<i64>>,
    /// `set_rate_limit`: see `bandwidth_up_bps`.
    #[serde(
        default,
        deserialize_with = "de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub bandwidth_down_bps: Option<Option<i64>>,
    /// `set_tags`: replacement tag list (empty clears).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// `set_sort_order`: per-route sort values.
    #[serde(default)]
    pub sort_orders: Vec<SortOrderItem>,
}

/// Batch-ops request body (`POST /api/v1/routes/batch-ops`).
/// `route_ids` are deduped preserving order; for `set_sort_order`
/// they may be omitted and derived from `params.sort_orders`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchOpsRequest {
    pub mode: BatchMode,
    pub op: BatchOpKind,
    #[serde(default)]
    pub route_ids: Vec<Uuid>,
    #[serde(default)]
    pub params: BatchOpParams,
    /// If provided, every selected route must still match the preview.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub expected_revisions: std::collections::BTreeMap<Uuid, String>,
}

/// Preview values contain only the relevant public placement or destinations.
/// Credentials, private hop metadata and unrelated settings are never returned.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BatchOpChange {
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub config_revision: String,
    pub affected_node_count: usize,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BatchOpPreviewItem {
    pub index: usize,
    pub route_id: Uuid,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change: Option<BatchOpChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct BatchOpsPreview {
    pub mode: BatchMode,
    pub op: BatchOpKind,
    pub results: Vec<BatchOpPreviewItem>,
}

/// Per-item outcome of a batch-ops request.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchOpItemResult {
    pub index: usize,
    pub route_id: Uuid,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
}

/// Batch-ops result with per-item outcomes.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchOpsResponse {
    pub mode: BatchMode,
    pub op: BatchOpKind,
    pub results: Vec<BatchOpItemResult>,
}

/// One exported port-table row: a route bound to one listen host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PortTableRow {
    pub route_id: Uuid,
    pub remark: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    pub protocol: String,
    pub host: String,
    pub port_start: u32,
    pub port_end: u32,
}

/// Exported port table (`GET /api/v1/routes/export-port-table?fmt=json`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportPortTableResponse {
    pub rows: Vec<PortTableRow>,
    pub total: u64,
}

/// Announcement severity vocabulary (stored verbatim in the DB).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnnouncementSeverity {
    #[default]
    Info,
    Warning,
    Critical,
}

/// Announcement create body (admin only). `workspace_id` absent or
/// `null` = global announcement; `publish_at` absent = now.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnouncementCreateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub severity: AnnouncementSeverity,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Announcement update body (admin only): absent = unchanged,
/// explicit `null` on `workspace_id`/`expires_at` clears them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnouncementUpdateRequest {
    #[serde(
        default,
        deserialize_with = "de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub workspace_id: Option<Option<Uuid>>,
    pub title: Option<String>,
    pub body: Option<String>,
    pub severity: Option<AnnouncementSeverity>,
    pub pinned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_at: Option<DateTime<Utc>>,
    #[serde(
        default,
        deserialize_with = "de_opt_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<Option<DateTime<Utc>>>,
}

/// Announcement view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnouncementResponse {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub severity: AnnouncementSeverity,
    pub pinned: bool,
    pub publish_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Node-status counts for the public status page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeStatusCounts {
    pub total: u64,
    pub online: u64,
    pub offline: u64,
    pub drain: u64,
    pub paused_quota: u64,
}

/// Route lifecycle counts for the public status page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteStatusCounts {
    pub total: u64,
    pub active: u64,
    pub suspended: u64,
    pub expired_suspended: u64,
    pub quota_exceeded: u64,
    pub suspended_extension: u64,
}

/// Route-node sync-state counts for the public status page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncStatusCounts {
    pub total: u64,
    pub synced: u64,
    pub received: u64,
    pub bound: u64,
    pub pending: u64,
    pub failed: u64,
}

/// One sanitized per-node entry: name/status/updated only — never ids,
/// addresses, endpoints, keys, ports, or group/workspace topology.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicNodeStatus {
    pub name: String,
    pub status: String,
    /// Max `route_node_status.updated_at` for this node, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Public status page payload (unauthenticated, sanitized).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicStatusResponse {
    pub generated_at: DateTime<Utc>,
    pub node_counts: NodeStatusCounts,
    pub route_counts: RouteStatusCounts,
    pub sync_counts: SyncStatusCounts,
    pub nodes: Vec<PublicNodeStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_ops_request_round_trips_and_rejects_unknown() {
        let v: BatchOpsRequest = serde_json::from_str(
            r#"{"mode":"atomic","op":"set_rate_limit","route_ids":[],
                "params":{"bandwidth_up_bps":null,"bandwidth_down_bps":42}}"#,
        )
        .expect("valid");
        assert_eq!(v.params.bandwidth_up_bps, Some(None));
        assert_eq!(v.params.bandwidth_down_bps, Some(Some(42)));
        let absent: BatchOpsRequest =
            serde_json::from_str(r#"{"mode":"best_effort","op":"suspend"}"#).expect("defaults");
        assert_eq!(absent.route_ids, Vec::<Uuid>::new());
        assert_eq!(absent.params.bandwidth_up_bps, None);
        let bad: Result<BatchOpsRequest, _> =
            serde_json::from_str(r#"{"mode":"atomic","op":"suspend","route_ids":[],"bogus":1}"#);
        assert!(bad.is_err());
    }

    #[test]
    fn announcement_update_double_option_clear() {
        let v: AnnouncementUpdateRequest =
            serde_json::from_str(r#"{"workspace_id":null,"expires_at":null}"#).expect("valid");
        assert_eq!(v.workspace_id, Some(None));
        assert_eq!(v.expires_at, Some(None));
        let empty = AnnouncementUpdateRequest::default();
        assert_eq!(empty.workspace_id, None);
    }
}
