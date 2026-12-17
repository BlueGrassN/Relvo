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
//! `1..=15s`, streams exactly 1 — agent-`denied` otherwise), so a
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
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use relvo_core::dns::valid_target_host;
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
    DiagInflightLimiter, MAX_INFLIGHT_GLOBAL, MAX_INFLIGHT_PER_SUBJECT, MAX_TIMEOUT_MS, reply_wait,
    validate_reply_budget,
};
use crate::services::auth::policy::{SCOPE_DIAG_RUN, require_scope};
use crate::services::auth::sha256::hex_decode;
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
    pub p95_ms: f64,
    pub jitter_ms: f64,
    pub samples: usize,
    pub loss_ratio: f64,
}

type MatrixRows = Arc<Mutex<VecDeque<(tokio::time::Instant, DiagSegmentResult)>>>;

/// Panel-wide recorded-segment store shared by every dispatcher
/// instance (router-built and sweep-built alike), lazily initialized
/// so `HubDiagTaskDispatcher::new` keeps its signature. Rows are
/// plain proto segments: panel-core cannot hold agent `MatrixProbe`
/// rows without a `relvo-diag` dependency edge.
fn panel_matrix_store() -> MatrixRows {
    static STORE: OnceLock<MatrixRows> = OnceLock::new();
    STORE
        .get_or_init(|| Arc::new(Mutex::new(VecDeque::new())))
        .clone()
}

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
            matrix: panel_matrix_store(),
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
            matrix: panel_matrix_store(),
        }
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
        let expected_task_id = req.task_id.clone();
        let wait = reply_wait(wait_budget_ms, self.hub.limits().pending_ttl);
        let correlation_id = Uuid::new_v4().to_string();
        let (_msg_id, mut rx) = self.hub.dispatch_web_request(
            node_id,
            Payload::DiagTaskRequest(req),
            &correlation_id,
            Some(principal),
        )?;
        let event = await_completion(&mut rx, wait, &expected_task_id).await?;
        self.record_segments(&event.segments);
        Ok(event)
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

/// Periodic matrix sweep: every [`MATRIX_SWEEP_INTERVAL`] (first tick
/// consumed, mirroring the lifecycle sweep), dispatch one segment
/// probe per connected node (concurrency capped at
/// `MATRIX_SWEEP_CONCURRENCY`) using the node's first direct rule
/// and its first target. Rows land in the shared recorder via
/// `segment()` completions — failed/denied probes record nothing.
/// The sweep principal is the nil UUID (system-initiated; limiter
/// accounting only). Ends when the returned handle is aborted.
#[must_use]
pub fn spawn_matrix_sweep(
    hub: Arc<Hub>,
    dispatcher: Arc<HubDiagTaskDispatcher>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(MATRIX_SWEEP_INTERVAL);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let nodes = hub.connected_nodes();
            for chunk in nodes.chunks(MATRIX_SWEEP_CONCURRENCY) {
                let probes = chunk
                    .iter()
                    .map(|node_id| sweep_node(hub.clone(), dispatcher.clone(), *node_id));
                futures_util::future::join_all(probes).await;
            }
        }
    })
}

async fn sweep_node(hub: Arc<Hub>, dispatcher: Arc<HubDiagTaskDispatcher>, node_id: Uuid) {
    let Ok(snapshot) = hub.snapshots.preview(node_id).await else {
        return;
    };
    let Some(rule) = snapshot.rules.first() else {
        return;
    };
    let Some(target) = rule.targets.first() else {
        return;
    };
    if rule.rule_id.is_empty() || target.host.is_empty() || target.port == 0 {
        return;
    }
    let req = DiagTaskRequest {
        task_id: Uuid::new_v4().to_string(),
        rule_id: rule.rule_id.clone(),
        target_host: target.host.clone(),
        target_port: target.port,
        probe_count: 3,
        timeout_ms: 2000,
        include_hops: true,
    };
    // Any error here is ordinary churn (disconnect, agent denial,
    // pending expiry): the sweep tick continues with the next node.
    let _ = dispatcher.segment(node_id, req, Uuid::nil().into()).await;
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
        .route("/api/v1/nodes/{node_id}/diag-segment", post(run_segment))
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

async fn run_segment(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Path(node_id): Path<Uuid>,
    dispatcher: Option<Extension<Arc<dyn DiagTaskDispatcher>>>,
    Json(body): Json<DiagTaskRequestDto>,
) -> Result<Json<ApiResponse<DiagProgressEventDto>>, ApiError> {
    authorize_diag(&state, &subject).await?;
    let req = validate_segment(&body)?;
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    let event = dispatcher.segment(node_id, req, (&subject).into()).await?;
    Ok(Json(ApiResponse::new(progress_dto(&event)?)))
}

async fn run_throughput(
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
) -> Result<Json<ApiResponse<RingLogSnapshotDto>>, ApiError> {
    authorize_diag(&state, &subject).await?;
    let req = validate_ring_log(node_id, &query)?;
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    let snapshot = dispatcher.ring_log(node_id, req, subject.user_id).await?;
    Ok(Json(ApiResponse::new(ring_log_dto(&snapshot))))
}

fn invalid(field: &'static str, message: &'static str) -> ApiError {
    let mut err = ApiError::new(ErrorCode::ValidationFailed, message);
    err.params.insert("field".to_owned(), field.to_owned());
    err
}

fn validate_segment(dto: &DiagTaskRequestDto) -> Result<DiagTaskRequest, ApiError> {
    if dto.task_id.is_nil() {
        return Err(invalid("task_id", "task_id is invalid"));
    }
    if dto.rule_id.is_nil() {
        return Err(invalid("rule_id", "rule_id is invalid"));
    }
    let bare = dto
        .target_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&dto.target_host);
    if dto.target_host.is_empty()
        || dto.target_host.len() > 255
        || dto
            .target_host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || bare.is_empty()
        || !valid_target_host(bare)
    {
        return Err(invalid("target_host", "target_host is invalid"));
    }
    if !(1..=65_535).contains(&dto.target_port) {
        return Err(invalid("target_port", "target_port must be in 1..=65535"));
    }
    if !(1..=MAX_SEGMENT_PROBES).contains(&dto.probe_count) {
        return Err(invalid("probe_count", "probe_count must be in 1..=8"));
    }
    if !(1..=MAX_TIMEOUT_MS).contains(&dto.timeout_ms) {
        return Err(invalid("timeout_ms", "timeout_ms must be in 1..=15000"));
    }
    Ok(DiagTaskRequest {
        task_id: dto.task_id.to_string(),
        rule_id: dto.rule_id.to_string(),
        target_host: dto.target_host.clone(),
        target_port: dto.target_port,
        probe_count: dto.probe_count,
        timeout_ms: dto.timeout_ms,
        include_hops: dto.include_hops,
    })
}

fn validate_throughput(dto: &DiagThroughputRequestDto) -> Result<DiagThroughputRequest, ApiError> {
    if dto.task_id.is_nil() {
        return Err(invalid("task_id", "task_id is invalid"));
    }
    if dto.target_node_id.is_nil() {
        return Err(invalid("target_node_id", "target_node_id is invalid"));
    }
    if dto.endpoint.is_empty()
        || dto.endpoint.len() > 512
        || dto
            .endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid("endpoint", "endpoint is invalid"));
    }
    if !(1..=MAX_THROUGHPUT_SECS).contains(&dto.duration_secs) {
        return Err(invalid("duration_secs", "duration_secs must be in 1..=15"));
    }
    if dto.streams != 1 {
        return Err(invalid("streams", "streams must be 1"));
    }
    if dto.via_endpoint.len() > 512 || dto.via_endpoint.chars().any(char::is_control) {
        return Err(invalid("via_endpoint", "via_endpoint is invalid"));
    }
    if dto.server_name.len() > 512
        || dto
            .server_name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid("server_name", "server_name is invalid"));
    }
    let pinned = dto.pinned_spki_sha256.to_lowercase();
    if !pinned.is_empty() && (pinned.len() != 64 || hex_decode(&pinned).is_none()) {
        return Err(invalid(
            "pinned_spki_sha256",
            "pinned_spki_sha256 must be empty or 64 hex chars",
        ));
    }
    // Request-only secret: hex-decoded for the wire, never logged.
    let tunnel_credential = match &dto.tunnel_credential {
        None => Vec::new(),
        Some(secret) => {
            let text = secret.expose();
            if text.is_empty() {
                Vec::new()
            } else {
                hex_decode(&text.to_lowercase())
                    .ok_or_else(|| invalid("tunnel_credential", "tunnel_credential must be hex"))?
            }
        }
    };
    Ok(DiagThroughputRequest {
        task_id: dto.task_id.to_string(),
        target_node_id: dto.target_node_id.to_string(),
        endpoint: dto.endpoint.clone(),
        scheme: dto.scheme.clone(),
        duration_secs: dto.duration_secs,
        streams: dto.streams,
        via_endpoint: dto.via_endpoint.clone(),
        server_name: dto.server_name.clone(),
        pinned_spki_sha256: pinned,
        tunnel_credential,
    })
}

fn parse_min_level(raw: &str) -> Result<i32, ApiError> {
    let value = match raw.to_lowercase().as_str() {
        "trace" => ProtoLogLevel::Trace,
        "debug" => ProtoLogLevel::Debug,
        "info" => ProtoLogLevel::Info,
        "warn" => ProtoLogLevel::Warn,
        "error" => ProtoLogLevel::Error,
        _ => return Err(invalid("min_level", "min_level is invalid")),
    };
    Ok(i32::from(value))
}

fn validate_ring_log(node_id: Uuid, query: &RingLogQuery) -> Result<RingLogRequest, ApiError> {
    let max_entries = query.max_entries.unwrap_or(0);
    if max_entries > MAX_RING_LOG_ENTRIES {
        return Err(invalid("max_entries", "max_entries must be at most 1000"));
    }
    if query.since_unix.is_some_and(|since| since < 0) {
        return Err(invalid("since_unix", "since_unix must be >= 0"));
    }
    let min_level = match &query.min_level {
        None => i32::from(ProtoLogLevel::Unspecified),
        Some(raw) if raw.is_empty() => i32::from(ProtoLogLevel::Unspecified),
        Some(raw) => parse_min_level(raw)?,
    };
    Ok(RingLogRequest {
        node_id: node_id.to_string(),
        max_entries,
        since_unix: query.since_unix,
        min_level,
    })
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
