//! Segment / throughput diagnostic tasks + ring-log pull
//! (`POST /nodes/{id}/diag-segment`, `POST
//! /nodes/{id}/diag-throughput`, `GET /nodes/{id}/ring-log`).
//!
//! Mirrors [`crate::routes::diag_reach`] (auth pipeline, in-flight
//! limiter, hub pending registry) for the two remaining control
//! payloads:
//!
//! - segment + throughput are long-running agent jobs (payloads
//!   25/26) streaming `DiagProgressEvent`s (payload 27) with a
//!   per-task `seq`. The route registers one pending waiter per
//!   dispatch (fresh correlation id, like reachability) and awaits
//!   the COMPLETED/FAILED terminal event (agent sets
//!   `completed=true` for both), returning it as data — agent
//!   verdicts/errors inside the event are `200`, never re-mapped.
//!   Waits are capped at the hub pending TTL (see
//!   `diag_reach::reply_wait`): production wiring wanting the full
//!   agent budget must set `pending_ttl` above the job bound.
//! - ring-log (payload 36 -> 30) is a single request/response.
//!
//! Shape validation mirrors agent bounds (segment probe count
//! `1..=8`, per-probe timeout `1..=15000ms`; throughput duration
//! `1..=15s`, TCP streams `1..=8` or one UDP stream), so a
//! `400` here always means the agent would have refused too.
//! Timeout/closed/mismatch map to the same frozen `409 CONFLICT`
//! with `params{reason}` as reachability (no timeout `ErrorCode`).
//!
//! Segment throughput semantics: the path node is always the
//! dispatching/probing node; throughput additionally names the
//! target node in the body (`target_node_id`) — the probing node
//! generates traffic TO the target. Reachability (see
//! [`super::diag_reach`]) likewise runs from the dispatching node.
//!
//! Matrix recording: every completed segment dispatch (user-triggered
//! or periodic sweep, below) records its real segment rows into the
//! panel-wide bounded store on [`HubDiagTaskDispatcher`]; stats are
//! computed over those rows only — no row is ever fabricated.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

pub mod links;
pub mod listener;
mod sweep;
mod validation;
use crate::dto::diag::DiagPathRequestDto;
use validation::{transfer_limits, validate_ring_log, validate_segment, validate_throughput};
mod series;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    ControlEnvelope, DiagProgressEvent, DiagSegmentResult, DiagTaskRequest, DiagThroughputRequest,
    LogLevel as ProtoLogLevel, RingLogRequest, RingLogSnapshot,
};
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::dto::{
    ApiResponse, DiagErrorDto, DiagProgressEventDto, DiagSegmentResultDto, DiagStage,
    DiagTaskRequestDto, DiagThroughputRequestDto, LogLevel, RingLogEntryDto, RingLogSnapshotDto,
};
use crate::error::{ApiError, ErrorCode};
use crate::hub::Hub;
use crate::hub::web::DiagViewer;
use crate::routes::auth::AuthSubjectExtractor;
use crate::routes::diag_reach::{
    DiagInflightLimiter, MAX_INFLIGHT_GLOBAL, MAX_INFLIGHT_PER_SUBJECT, reply_wait,
    validate_reply_budget,
};
use crate::services::auth::policy::{SCOPE_DIAG_RUN, require_scope};

use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource};

/// Ring-log page cap (panel-side; the agent ring is smaller in
/// practice, this only bounds the HTTP response).
pub const MAX_RING_LOG_ENTRIES: u32 = 1000;
/// Agent segment bound (tcping echo count).
pub const MAX_SEGMENT_PROBES: u32 = 8;
/// Agent throughput bound (`relvo_diag::throughput::duration`).
pub const MAX_THROUGHPUT_SECS: u32 = 15;

/// Panel matrix store bounds (recorded segment rows, newest kept).
const MATRIX_CAPACITY: usize = 1024;
const MATRIX_RETENTION: Duration = Duration::from_secs(3600);
/// Periodic matrix sweep cadence + per-node dispatch concurrency cap.
pub const MATRIX_SWEEP_INTERVAL: Duration = Duration::from_secs(300);
const MATRIX_SWEEP_CONCURRENCY: usize = 4;

/// Aggregated RTT statistics over recorded segment rows in a window.
/// Mirrors `relvo_diag::matrix::MatrixStats` semantics (nearest-rank
/// p95, successive-sample jitter, unreachable share as loss) —
/// duplicated here because panel-core has no `relvo-diag` edge.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiagMatrixStats {
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    pub p95_ms: f64,
    pub jitter_ms: f64,
    pub samples: usize,
    pub loss_ratio: f64,
}

type MatrixRows = Arc<Mutex<VecDeque<(tokio::time::Instant, DiagSegmentResult)>>>;

// Counts here are bounded by the panel store capacity (1024 rows),
// far below f64's exact-integer range.
#[allow(clippy::cast_precision_loss)]
fn matrix_stats_over(
    rows: &[(tokio::time::Instant, DiagSegmentResult)],
    window: Duration,
    now: tokio::time::Instant,
) -> DiagMatrixStats {
    let mut in_window: Vec<&(tokio::time::Instant, DiagSegmentResult)> = rows
        .iter()
        .filter(|(at, _)| now.saturating_duration_since(*at) < window)
        .collect();
    let samples = in_window.len();
    let loss_ratio = if samples == 0 {
        0.0
    } else {
        in_window.iter().filter(|(_, s)| !s.reachable).count() as f64 / samples as f64
    };
    in_window.retain(|(_, s)| s.reachable && s.latency_ms.is_finite());
    in_window.sort_by_key(|(at, _)| *at);
    let mut latencies: Vec<f64> = in_window.iter().map(|(_, s)| s.latency_ms).collect();
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95_ms = if latencies.is_empty() {
        0.0
    } else {
        latencies[(latencies.len() * 95).div_ceil(100) - 1]
    };
    let jitter_ms = if in_window.len() < 2 {
        0.0
    } else {
        let successive: Vec<f64> = in_window
            .windows(2)
            .map(|w| (w[1].1.latency_ms - w[0].1.latency_ms).abs())
            .collect();
        successive.iter().sum::<f64>() / successive.len() as f64
    };
    DiagMatrixStats {
        min_ms: latencies.first().copied().unwrap_or_default(),
        avg_ms: latencies.iter().sum::<f64>() / latencies.len().max(1) as f64,
        max_ms: latencies.last().copied().unwrap_or_default(),
        p95_ms,
        jitter_ms,
        samples,
        loss_ratio,
    }
}

/// Dispatcher seam for payloads 25/26/36. Production impl is
/// [`HubDiagTaskDispatcher`]; tests inject fakes (same pattern as
/// reachability's `DiagDispatcher`).
#[async_trait]
pub trait DiagTaskDispatcher: Send + Sync {
    async fn listener(
        &self,
        _db: &sea_orm::DatabaseConnection,
        _id: Uuid,
        _req: listener::ListenerCheck,
        _viewer: DiagViewer,
    ) -> Result<listener::ListenerResult, ApiError> {
        Err(ApiError::internal("listener diagnostics not configured"))
    }

    async fn segment(
        &self,
        node_id: Uuid,
        req: DiagTaskRequest,
        principal: DiagViewer,
    ) -> Result<DiagProgressEvent, ApiError>;
    async fn throughput(
        &self,
        node_id: Uuid,
        req: DiagThroughputRequest,
        principal: DiagViewer,
    ) -> Result<DiagProgressEvent, ApiError>;
    async fn ring_log(
        &self,
        node_id: Uuid,
        req: RingLogRequest,
        principal: Uuid,
    ) -> Result<RingLogSnapshot, ApiError>;
}

/// Production dispatcher over the hub pending registry.
pub struct HubDiagTaskDispatcher {
    hub: Arc<Hub>,
    limiter: Arc<DiagInflightLimiter>,
    matrix: MatrixRows,
}

impl HubDiagTaskDispatcher {
    #[must_use]
    pub fn new(hub: Arc<Hub>) -> Self {
        Self::with_caps(hub, MAX_INFLIGHT_GLOBAL, MAX_INFLIGHT_PER_SUBJECT)
    }

    #[must_use]
    pub fn with_caps(hub: Arc<Hub>, global_cap: usize, per_subject_cap: usize) -> Self {
        Self {
            hub,
            limiter: Arc::new(DiagInflightLimiter::new(global_cap, per_subject_cap)),
            matrix: MatrixRows::default(),
        }
    }

    /// Build over a caller-shared limiter (the panel router wires
    /// ONE limiter into both diag dispatchers so the global and
    /// per-subject caps bound all diag traffic jointly).
    #[must_use]
    pub fn with_limiter(hub: Arc<Hub>, limiter: Arc<DiagInflightLimiter>) -> Self {
        Self {
            hub,
            limiter,
            matrix: MatrixRows::default(),
        }
    }

    /// Share only within the assembled panel, even in a multi-panel process.
    #[must_use]
    pub fn with_links(mut self, links: &links::LinkWindow) -> Self {
        self.matrix = links.0.clone();
        self
    }

    /// Record completed segment rows (real agent observations only).
    /// A poisoned store lock skips recording rather than failing the
    /// dispatch the rows came from.
    fn record_segments(&self, segments: &[DiagSegmentResult]) {
        if segments.is_empty() {
            return;
        }
        let Ok(mut rows) = self.matrix.lock() else {
            return;
        };
        let now = tokio::time::Instant::now();
        for segment in segments {
            rows.push_back((now, segment.clone()));
        }
        rows.retain(|(at, _)| now.saturating_duration_since(*at) < MATRIX_RETENTION);
        while rows.len() > MATRIX_CAPACITY {
            rows.pop_front();
        }
    }

    /// [`DiagMatrixStats`] over recorded rows inside `window`.
    #[must_use]
    pub fn matrix_stats(&self, window: Duration) -> DiagMatrixStats {
        let rows: Vec<(tokio::time::Instant, DiagSegmentResult)> = self
            .matrix
            .lock()
            .map(|rows| rows.iter().cloned().collect())
            .unwrap_or_default();
        matrix_stats_over(&rows, window, tokio::time::Instant::now())
    }
}

#[async_trait]
impl DiagTaskDispatcher for HubDiagTaskDispatcher {
    async fn listener(
        &self,
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
        req: listener::ListenerCheck,
        viewer: DiagViewer,
    ) -> Result<listener::ListenerResult, ApiError> {
        let _permit = self.limiter.try_acquire(viewer.user_id)?;
        self.hub.check_listener(db, id, req, viewer).await
    }

    async fn segment(
        &self,
        node_id: Uuid,
        req: DiagTaskRequest,
        principal: DiagViewer,
    ) -> Result<DiagProgressEvent, ApiError> {
        // Budget-vs-TTL validation before any permit/registration:
        // the agent shares one deadline across probes (per-probe cap
        // `timeout_ms`, total also capped agent-side), so the
        // per-probe timeout is the right budget model — a job that
        // cannot fit inside the pending TTL (minus grace) can never
        // reply in time: validation error, not a late timeout.
        let wait_budget_ms = req.timeout_ms.saturating_mul(req.probe_count.max(1));
        validate_reply_budget(
            Duration::from_millis(u64::from(req.timeout_ms)),
            self.hub.limits().pending_ttl,
            "timeout_ms",
        )?;
        if !self.hub.is_connected(node_id) {
            return Err(ApiError::not_found("agent node not connected"));
        }
        let _permit = self.limiter.try_acquire(principal.user_id)?;
        let wait = reply_wait(wait_budget_ms, self.hub.limits().pending_ttl);
        self.series(node_id, &req, principal, wait).await
    }

    async fn throughput(
        &self,
        node_id: Uuid,
        req: DiagThroughputRequest,
        principal: DiagViewer,
    ) -> Result<DiagProgressEvent, ApiError> {
        // Budget-vs-TTL validation before any permit/registration
        // (see `segment`): a throughput duration that cannot fit
        // inside the pending TTL (minus grace) is a validation
        // error at request time, not a late timeout.
        validate_reply_budget(
            Duration::from_secs(u64::from(req.duration_secs)),
            self.hub.limits().pending_ttl,
            "duration_secs",
        )?;
        if !self.hub.is_connected(node_id) {
            return Err(ApiError::not_found("agent node not connected"));
        }
        let _permit = self.limiter.try_acquire(principal.user_id)?;
        let wait = reply_wait(
            req.duration_secs.saturating_mul(1000),
            self.hub.limits().pending_ttl,
        );
        self.hub.throughput(node_id, req, principal, wait).await
    }

    async fn ring_log(
        &self,
        node_id: Uuid,
        req: RingLogRequest,
        principal: Uuid,
    ) -> Result<RingLogSnapshot, ApiError> {
        if !self.hub.is_connected(node_id) {
            return Err(ApiError::not_found("agent node not connected"));
        }
        let _permit = self.limiter.try_acquire(principal)?;
        let wait = self.hub.limits().pending_ttl;
        let correlation_id = Uuid::new_v4().to_string();
        let (_msg_id, mut rx) = self.hub.dispatch_with_pending(
            node_id,
            Payload::RingLogRequest(req),
            &correlation_id,
        )?;
        await_snapshot(&mut rx, wait, node_id).await
    }
}

/// Probe the currently installed directed edges. The sweep runs on
/// each interval and never opens a background connection to a business target.
#[must_use]
pub fn spawn_matrix_sweep(
    hub: Arc<Hub>,
    dispatcher: Arc<HubDiagTaskDispatcher>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(MATRIX_SWEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        let mut cursor = 0;
        loop {
            ticker.tick().await;
            cursor = sweep::measure(&hub, &dispatcher, cursor).await;
        }
    })
}

fn conflict(reason: &'static str, message: &'static str) -> ApiError {
    let mut err = ApiError::new(ErrorCode::Conflict, message);
    err.params.insert("reason".to_owned(), reason.to_owned());
    err
}

/// Await `DiagProgressEvent`s until the terminal (`completed`) one;
/// intermediate events are consumed (registry already dedups by
/// seq) but only the terminal event is returned.
async fn await_completion(
    rx: &mut mpsc::Receiver<ControlEnvelope>,
    wait: Duration,
    expected_task_id: &str,
) -> Result<DiagProgressEvent, ApiError> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(conflict("timeout", "agent did not reply in time"));
        }
        let envelope = match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(envelope)) => envelope,
            Ok(None) => return Err(conflict("closed", "agent reply channel closed")),
            Err(_) => return Err(conflict("timeout", "agent did not reply in time")),
        };
        match envelope.payload {
            Some(Payload::DiagProgressEvent(event)) => {
                if event.task_id != expected_task_id {
                    return Err(conflict(
                        "task_mismatch",
                        "agent reply task_id does not match request",
                    ));
                }
                if event.completed {
                    return Ok(event);
                }
            }
            _ => {
                return Err(conflict(
                    "unexpected_payload",
                    "agent reply is not a diag progress event",
                ));
            }
        }
    }
}

/// Await one `RingLogSnapshot` reply for `expected_node`.
async fn await_snapshot(
    rx: &mut mpsc::Receiver<ControlEnvelope>,
    wait: Duration,
    expected_node: Uuid,
) -> Result<RingLogSnapshot, ApiError> {
    let envelope = match tokio::time::timeout(wait, rx.recv()).await {
        Ok(Some(envelope)) => envelope,
        Ok(None) => return Err(conflict("closed", "agent reply channel closed")),
        Err(_) => return Err(conflict("timeout", "agent did not reply in time")),
    };
    match envelope.payload {
        Some(Payload::RingLogSnapshot(snapshot)) => {
            let got = Uuid::parse_str(&snapshot.node_id).unwrap_or_default();
            if got == expected_node {
                Ok(snapshot)
            } else {
                Err(conflict(
                    "node_mismatch",
                    "agent reply node_id does not match request",
                ))
            }
        }
        _ => Err(conflict(
            "unexpected_payload",
            "agent reply is not a ring-log snapshot",
        )),
    }
}

/// Router with the full mount paths; the dispatcher travels as an
/// axum `Extension` (absent extension fails closed `500`).
pub fn router(dispatcher: Arc<dyn DiagTaskDispatcher>) -> Router<AppState> {
    Router::new()
        .route("/api/v1/diag/links", get(links::read))
        .route(
            "/api/v1/nodes/{node_id}/diag-listener",
            post(listener::check),
        )
        .route("/api/v1/nodes/{node_id}/diag-segment", post(run_segment))
        .route(
            "/api/v1/nodes/{node_id}/diag-throughput-path",
            post(run_path),
        )
        .route(
            "/api/v1/nodes/{node_id}/diag-throughput",
            post(run_throughput),
        )
        .route("/api/v1/nodes/{node_id}/ring-log", get(run_ring_log))
        .layer(Extension(dispatcher))
}

async fn authorize_diag(
    state: &AppState,
    subject: &crate::traits::AuthSubject,
) -> Result<(), ApiError> {
    require_scope(subject, SCOPE_DIAG_RUN)?;
    state
        .authorizer
        .authorize(subject, AuthAction::Create, AuthResource::Diag, None)
        .await
}

async fn authorize_route_diagnostic(
    state: &AppState,
    subject: &crate::traits::AuthSubject,
    id: Uuid,
) -> Result<(), ApiError> {
    if subject.role != crate::services::auth::ROLE_SUPER_ADMIN {
        let route = crate::services::route::RouteService::from_state(state)
            .get(id)
            .await?;
        state
            .authorizer
            .authorize(
                subject,
                AuthAction::Read,
                AuthResource::Route,
                Some(route.workspace_id),
            )
            .await?;
    }
    Ok(())
}

pub async fn run_segment(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Path(node_id): Path<Uuid>,
    dispatcher: Option<Extension<Arc<dyn DiagTaskDispatcher>>>,
    Json(body): Json<DiagTaskRequestDto>,
) -> Result<Json<ApiResponse<DiagProgressEventDto>>, ApiError> {
    authorize_diag(&state, &subject).await?;
    let req = validate_segment(&body)?;
    authorize_route_diagnostic(&state, &subject, body.rule_id).await?;
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    let event = dispatcher.segment(node_id, req, (&subject).into()).await?;
    Ok(Json(ApiResponse::new(progress_dto(&event)?)))
}

#[utoipa::path(post,path="/api/v1/nodes/{node_id}/diag-throughput-path",
    params(("node_id"=Uuid, description="Enrolled ingress node")),
    request_body=DiagPathRequestDto,
    responses((status=200,description="Acknowledged signed path measurement",body=ApiResponse<DiagProgressEventDto>),
    (status=403,description="Operator speed-test scope required")))]
pub async fn run_path(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Path(node_id): Path<Uuid>,
    dispatcher: Option<Extension<Arc<dyn DiagTaskDispatcher>>>,
    Json(body): Json<DiagPathRequestDto>,
) -> Result<Json<ApiResponse<DiagProgressEventDto>>, ApiError> {
    require_scope(&subject, crate::services::auth::policy::SCOPE_SPEEDTEST_RUN)?;
    authorize_diag(&state, &subject).await?;
    if body.task_id.is_nil() || body.rule_id.is_nil() {
        return Err(invalid("rule_id", "expected non-nil task and rule ids"));
    }
    authorize_route_diagnostic(&state, &subject, body.rule_id).await?;
    let (max_bytes, bandwidth_bps) = transfer_limits(
        &body.protocol,
        body.streams,
        body.duration_secs,
        body.max_bytes,
        body.bandwidth_bps,
    )?;
    let req = DiagThroughputRequest {
        task_id: body.task_id.to_string(),
        rule_id: body.rule_id.to_string(),
        protocol: body.protocol,
        duration_secs: body.duration_secs,
        streams: body.streams,
        max_bytes,
        bandwidth_bps,
        ..Default::default()
    };
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    let event = dispatcher
        .throughput(node_id, req, (&subject).into())
        .await?;
    Ok(Json(ApiResponse::new(progress_dto(&event)?)))
}

pub async fn run_throughput(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Path(node_id): Path<Uuid>,
    dispatcher: Option<Extension<Arc<dyn DiagTaskDispatcher>>>,
    Json(body): Json<DiagThroughputRequestDto>,
) -> Result<Json<ApiResponse<DiagProgressEventDto>>, ApiError> {
    use crate::services::auth::policy::{SCOPE_SPEEDTEST_RUN, require_scope};
    require_scope(&subject, SCOPE_SPEEDTEST_RUN)?;
    authorize_diag(&state, &subject).await?;
    let req = validate_throughput(&body)?;
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    let event = dispatcher
        .throughput(node_id, req, (&subject).into())
        .await?;
    Ok(Json(ApiResponse::new(progress_dto(&event)?)))
}

/// Ring-log query (`GET .../ring-log?max_entries=&since_unix=&min_level=`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RingLogQuery {
    #[serde(default)]
    pub route_id: Option<Uuid>,
    #[serde(default)]
    pub max_entries: Option<u32>,
    #[serde(default)]
    pub since_unix: Option<i64>,
    #[serde(default)]
    pub min_level: Option<String>,
}

async fn run_ring_log(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Path(node_id): Path<Uuid>,
    dispatcher: Option<Extension<Arc<dyn DiagTaskDispatcher>>>,
    Query(query): Query<RingLogQuery>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    use crate::services::auth::{AUTH_METHOD_COOKIE, ROLE_SUPER_ADMIN};
    if subject.role != ROLE_SUPER_ADMIN || subject.auth_method != AUTH_METHOD_COOKIE {
        return Err(ApiError::forbidden("Operator session required"));
    }
    authorize_diag(&state, &subject).await?;
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    let result = if let Some(route) = query.route_id {
        fetch_route_log(dispatcher.as_ref(), subject.user_id, node_id, route, &query).await?
    } else {
        fetch_log(dispatcher.as_ref(), subject.user_id, node_id, &query).await?
    };
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(ApiResponse::new(result)),
    ))
}

/// Collect one rule's entries after the caller authorizes access to that
/// rule and node. Never fall back to a node-wide reply, even on old agents.
pub async fn fetch_route_log(
    dispatcher: &dyn DiagTaskDispatcher,
    actor: Uuid,
    node_id: Uuid,
    route_id: Uuid,
    query: &RingLogQuery,
) -> Result<RingLogSnapshotDto, ApiError> {
    if route_id.is_nil() || query.route_id.is_some_and(|id| id != route_id) {
        return Err(invalid("route_id", "invalid rule filter"));
    }
    let filter = RingLogQuery {
        route_id: Some(route_id),
        ..query.clone()
    };
    fetch_log(dispatcher, actor, node_id, &filter).await
}

async fn fetch_log(
    dispatcher: &dyn DiagTaskDispatcher,
    actor: Uuid,
    node_id: Uuid,
    query: &RingLogQuery,
) -> Result<RingLogSnapshotDto, ApiError> {
    let request = validate_ring_log(node_id, query)?;
    let snapshot = dispatcher.ring_log(node_id, request, actor).await?;
    if Uuid::parse_str(&snapshot.node_id).ok() != Some(node_id) {
        return Err(conflict("node_mismatch", "log identity mismatch"));
    }
    let mut response = ring_log_dto(&snapshot);
    if query.route_id.is_some() {
        // Never forward arbitrary text or a mismatched identity from a node.
        response.entries.retain(|entry| {
            entry.route_id == query.route_id
                && entry.target == relvo_proto::rule_failure::TARGET
                && relvo_proto::rule_failure::valid(&entry.message)
                && entry.level == LogLevel::Error
                && query
                    .since_unix
                    .is_none_or(|since| entry.timestamp.timestamp() >= since)
        });
        response
            .entries
            .drain(..response.entries.len().saturating_sub(20));
    }
    let max = query
        .max_entries
        .filter(|n| *n > 0)
        .unwrap_or(MAX_RING_LOG_ENTRIES) as usize;
    response
        .entries
        .drain(..response.entries.len().saturating_sub(max));
    Ok(response)
}

fn invalid(field: &'static str, message: &'static str) -> ApiError {
    let mut err = ApiError::new(ErrorCode::ValidationFailed, message);
    err.params.insert("field".to_owned(), field.to_owned());
    err
}

fn stage_dto(stage_state: i32) -> Option<DiagStage> {
    use relvo_proto::v1::DiagStage as ProtoStage;
    let stage = match stage_state {
        x if x == i32::from(ProtoStage::Started) => DiagStage::Started,
        x if x == i32::from(ProtoStage::Running) => DiagStage::Running,
        x if x == i32::from(ProtoStage::Completed) => DiagStage::Completed,
        x if x == i32::from(ProtoStage::Failed) => DiagStage::Failed,
        _ => return None,
    };
    Some(stage)
}

fn progress_dto(event: &DiagProgressEvent) -> Result<DiagProgressEventDto, ApiError> {
    let task_id = Uuid::parse_str(&event.task_id)
        .map_err(|_| ApiError::internal("agent returned malformed diag event"))?;
    Ok(DiagProgressEventDto {
        task_id,
        seq: event.seq,
        stage_state: stage_dto(event.stage_state),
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
            .map(|s| DiagSegmentResultDto {
                hop_index: s.hop_index,
                from_node_id: Uuid::parse_str(&s.from_node_id).unwrap_or_default(),
                to_label: s.to_label.clone(),
                latency_ms: s.latency_ms,
                packet_loss_pct: s.packet_loss_pct,
                reachable: s.reachable,
                error_message: s.error_message.clone(),
                handshake_rtt_ms: (s.handshake_rtt_ms > 0).then_some(s.handshake_rtt_ms),
                dns_ms: s.dns_ms,
            })
            .collect(),
        error: event.error.as_ref().map(|e| DiagErrorDto {
            code: e.code.clone(),
            message: e.message.clone(),
            params: e.params.clone(),
        }),
    })
}

fn level_dto(log_level: i32) -> LogLevel {
    match ProtoLogLevel::try_from(log_level).unwrap_or_default() {
        ProtoLogLevel::Trace => LogLevel::Trace,
        ProtoLogLevel::Debug => LogLevel::Debug,
        ProtoLogLevel::Info | ProtoLogLevel::Unspecified => LogLevel::Info,
        ProtoLogLevel::Warn => LogLevel::Warn,
        ProtoLogLevel::Error => LogLevel::Error,
    }
}

fn ring_log_dto(snapshot: &RingLogSnapshot) -> RingLogSnapshotDto {
    RingLogSnapshotDto {
        node_id: Uuid::parse_str(&snapshot.node_id).unwrap_or_default(),
        entries: snapshot
            .entries
            .iter()
            .map(|e| RingLogEntryDto {
                route_id: e
                    .route_id
                    .as_deref()
                    .and_then(|id| Uuid::parse_str(id).ok()),
                timestamp: chrono::DateTime::from_timestamp(e.timestamp_unix, 0)
                    .unwrap_or(chrono::DateTime::UNIX_EPOCH),
                level: level_dto(e.log_level),
                target: e.target.clone(),
                message: e.message.clone(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "diag/matrix_tests.rs"]
mod matrix_stats_tests;
