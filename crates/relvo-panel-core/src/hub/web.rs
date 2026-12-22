//! Typed projection of `PanelEvent` for the browser SSE endpoint.
//! The HTTP layer mounts the route and handles authentication order,
//! permits and `Last-Event-ID`.
//!
//! `PanelEvent` carries no sequence number. The SSE handler supplies
//! a monotonic `seq` to [`project`] when converting each event.

use std::collections::BTreeMap;

use relvo_proto::v1::{DiagProgressEvent, DiagSegmentResult, ErrorDetail};
use serde::Serialize;

use crate::traits::{AuthSubject, PanelEvent};
use uuid::Uuid;

/// Hub-published event types (the frozen `route.changed` is
/// published by the route service, not the hub).
pub mod event_type {
    /// Agent applied/reported a route sync state.
    pub const ROUTE_STATUS: &str = "route.status";
    /// Agent node metrics sample.
    pub const NODE_METRICS: &str = "node.metrics";
    /// Diagnostic progress (task-scoped; see `task_id` in payload).
    pub const DIAG_PROGRESS: &str = "diag.progress";
    /// Reachability probe result.
    pub const REACHABILITY_RESULT: &str = "reachability.result";
    /// Ring-log snapshot availability (entries count only; the
    /// snapshot itself goes to the pending waiter, never here).
    pub const RINGLOG_SNAPSHOT: &str = "ringlog.snapshot";
    /// Agent upgrade task status report.
    pub const UPGRADE_STATUS: &str = "upgrade.status";
}

/// Identifies a browser request by the authenticated user and that session's
/// workspace. This private bus metadata is never accepted from an agent
/// payload or included in the browser-facing projection.
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct DiagViewer {
    pub user_id: Uuid,
    pub workspace_id: Option<Uuid>,
}

impl From<&AuthSubject> for DiagViewer {
    fn from(subject: &AuthSubject) -> Self {
        Self {
            user_id: subject.user_id,
            workspace_id: subject.tenant_id,
        }
    }
}

impl From<Uuid> for DiagViewer {
    fn from(user_id: Uuid) -> Self {
        Self {
            user_id,
            workspace_id: None,
        }
    }
}

const VIEWER: &str = "_relvo_web_viewer";
#[must_use]
pub fn diag_viewer(event: &PanelEvent) -> Option<DiagViewer> {
    serde_json::from_value(event.payload.get(VIEWER)?.clone()).ok()
}

pub(crate) fn mark_viewer(payload: &mut serde_json::Value, viewer: Option<DiagViewer>) {
    if let (Some(object), Some(viewer)) = (payload.as_object_mut(), viewer) {
        object.insert(VIEWER.to_owned(), serde_json::json!(viewer));
    }
}

/// Web-stream projection of a [`PanelEvent`]. Serialized verbatim
/// by the SSE handler (`id: <seq>`, `event: <event_type>`,
/// `data: <payload JSON>`).
#[derive(Debug, Clone, PartialEq)]
pub struct WebEvent {
    /// Hub-local monotonic sequence (assigned by the mounter).
    pub seq: u64,
    pub event_type: String,
    pub actor_id: Option<uuid::Uuid>,
    pub payload: serde_json::Value,
    pub occurred_at_unix: i64,
}

/// Convert a panel event to a browser event for the SSE handler.
#[must_use]
pub fn project(event: &PanelEvent, seq: u64) -> WebEvent {
    let mut payload = event.payload.clone();
    if let Some(fields) = payload.as_object_mut() {
        fields.remove(VIEWER);
    }
    WebEvent {
        seq,
        event_type: event.event_type.clone(),
        actor_id: event.actor_id,
        payload,
        occurred_at_unix: event.occurred_at_unix,
    }
}

/// At most one record per authenticated edge plus the final target.
pub const MAX_DIAG_PROGRESS_SEGMENTS: usize = u8::MAX as usize + 1;

/// Web projection of one proto `DiagSegmentResult`. JSON keys
/// match `DiagSegmentResultDto` field-for-field; `from_node_id`
/// stays the wire string verbatim (the web DTO types it `string`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiagSegmentProjection {
    pub hop_index: u32,
    pub from_node_id: String,
    pub to_label: String,
    pub latency_ms: f64,
    pub packet_loss_pct: f64,
    pub reachable: bool,
    pub error_message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_rtt_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<f64>,
}

impl From<&DiagSegmentResult> for DiagSegmentProjection {
    fn from(segment: &DiagSegmentResult) -> Self {
        Self {
            hop_index: segment.hop_index,
            from_node_id: segment.from_node_id.clone(),
            to_label: segment.to_label.clone(),
            latency_ms: segment.latency_ms,
            packet_loss_pct: segment.packet_loss_pct,
            reachable: segment.reachable,
            error_message: segment.error_message.clone(),
            handshake_rtt_ms: (segment.handshake_rtt_ms > 0).then_some(segment.handshake_rtt_ms),
            dns_ms: segment.dns_ms,
        }
    }
}

/// Web projection of proto `ErrorDetail` on a diag progress
/// event. JSON keys match `DiagErrorDto` (`code`/`message`/
/// `params`); proto `ErrorDetail` has no `request_id`. `params`
/// is a `BTreeMap` so serialization order is deterministic.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiagErrorProjection {
    pub code: String,
    pub message: String,
    pub params: BTreeMap<String, String>,
}

impl From<&ErrorDetail> for DiagErrorProjection {
    fn from(error: &ErrorDetail) -> Self {
        Self {
            code: error.code.clone(),
            message: error.message.clone(),
            params: error
                .params
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

/// Web `diag.progress` payload schema (serialized verbatim as
/// the SSE `data:` JSON for [`event_type::DIAG_PROGRESS`]):
/// `task_id` (string), `seq` (u32), `stage_state` (proto
/// `DiagStage` as i32), `completed` (bool), `throughput_mbps`
/// (number), `segments` (array capped at [`MAX_DIAG_PROGRESS_SEGMENTS`]),
/// and `error` (a [`DiagErrorProjection`] or null).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiagProgressProjection {
    pub task_id: String,
    pub seq: u32,
    pub stage_state: i32,
    pub completed: bool,
    pub throughput_mbps: f64,
    pub bytes_transferred: u32,
    pub packets_sent: u32,
    pub packets_received: u32,
    pub packet_loss_pct: f64,
    pub jitter_ms: f64,
    pub segments: Vec<DiagSegmentProjection>,
    pub error: Option<DiagErrorProjection>,
}

/// Project a proto `DiagProgressEvent` into the web payload
/// schema. Segments past [`MAX_DIAG_PROGRESS_SEGMENTS`] are
/// dropped (first segments kept, wire order preserved) with a
/// warning; pending-waiter delivery is unaffected.
#[must_use]
pub fn project_diag_progress(event: &DiagProgressEvent, path_limit: u8) -> DiagProgressProjection {
    let limit = usize::from(path_limit) + 1;
    if event.segments.len() > limit {
        tracing::warn!(
            task_id = %event.task_id,
            received = event.segments.len(),
            kept = limit,
            "diag progress segments truncated for web projection"
        );
    }
    DiagProgressProjection {
        task_id: event.task_id.clone(),
        seq: event.seq,
        stage_state: event.stage_state,
        completed: event.completed,
        throughput_mbps: event.throughput_mbps,
        bytes_transferred: event.bytes_transferred,
        packets_sent: event.packets_sent,
        packets_received: event.packets_received,
        packet_loss_pct: event.packet_loss_pct,
        jitter_ms: event.jitter_ms,
        segments: event
            .segments
            .iter()
            .take(limit)
            .map(DiagSegmentProjection::from)
            .collect(),
        error: event.error.as_ref().map(DiagErrorProjection::from),
    }
}
