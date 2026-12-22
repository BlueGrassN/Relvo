//! Cross-node reachability probe endpoint.
//!
//! Merge [`router`] into the panel router. Like `routes/nodes.rs`,
//! it uses full `/api/v1/...` paths.
//!
//! ```
//! use std::sync::Arc;
//! use axum::Router;
//! use relvo_panel_core::{hub::Hub, routes::diag_reach, state::AppState};
//!
//! fn with_reachability(panel: Router<AppState>, hub: Arc<Hub>) -> Router<AppState> {
//!     let dispatcher = diag_reach::HubDiagDispatcher::new(hub);
//!     panel.merge(diag_reach::router(Arc::new(dispatcher)))
//! }
//! ```
//!
//! `POST /api/v1/nodes/{node_id}/diag-reachability` — the frozen DTO
//! and proto carry no node field, so the probing node is selected by
//! path (same convention as `/nodes/{id}/drain`).
//!
//! Pipeline: session cookie (`401`) → `diag:run` scope + `Diag`
//! authorizer (`403`) → shape-only validation (`400`) → injected
//! [`DiagDispatcher`] → proto result mapped field-for-field into the
//! DTO. The panel **never resolves DNS and never connects**: the
//! authoritative SSRF/port-25 checks run on the agent's final egress
//! after DNS (`relvo-diag` reachability), and agent verdicts
//! (`reachable=false`) are data returned as `200`, never re-mapped.
//!
//! Reachability semantics: the probe runs on the dispatching node
//! (node -> target from its final egress). The panel never probes
//! from an internet-side vantage and never fabricates results.
//!
//! Error mapping (frozen `ErrorCode` set has no timeout variant):
//! node unreachable → hub `404`; reply wait timeout / closed /
//! malformed / probe-id mismatch → `409 CONFLICT` with
//! `params{reason}`; route-level in-flight overflow → `429`.
//! Reply pairing follows protocol.md §4.1.2: the dispatcher mints a
//! fresh per-dispatch `correlation_id` (never the client `probe_id`,
//! so concurrent probes reusing a `probe_id` cannot evict or
//! misattribute each other's waiters) and the agent backfills
//! `correlation_id`/`reply_to = msg_id` on payload 29; the client
//! `probe_id` is retained only for the payload association check.
//! The reply wait is capped at the hub pending TTL (see
//! [`reply_wait`]): wiring that needs full 15s agent budgets plus
//! grace must set `pending_ttl` above the maximum wait (20s).

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::routing::post;
use axum::{Extension, Json, Router};
use dashmap::DashMap;
use relvo_core::dns::valid_target_host;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{ControlEnvelope, ReachabilityProbeRequest, ReachabilityProbeResult};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::dto::{ApiResponse, ReachabilityProbeRequestDto, ReachabilityProbeResultDto};
use crate::error::{ApiError, ErrorCode};
use crate::hub::Hub;
use crate::hub::web::DiagViewer;
use crate::routes::auth::AuthSubjectExtractor;
use crate::services::auth::policy::{SCOPE_DIAG_RUN, require_scope};
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource};

/// Mirror of `relvo_diag::reachability::probe_timeout` reject bound
/// (panel-core has no `relvo-diag` edge; agent re-validates).
pub const MAX_TIMEOUT_MS: u32 = 15_000;
/// Mirror of agent `require_valid_id` (`MAX_ID_LEN` in reachability.rs).
pub const MAX_ID_LEN: usize = 128;
/// Wire DNS-name cap, same bound as `relvo_core::dns::valid_target_host`.
pub const MAX_HOST_LEN: usize = 253;
/// Route-level in-flight caps limit both the total number of probes
/// awaiting a reply and concurrent probes per subject. These limits are
/// stricter than the hub registry's (256 global / 8 per node, `hub/limits.rs`).
pub const MAX_INFLIGHT_GLOBAL: usize = 32;
pub const MAX_INFLIGHT_PER_SUBJECT: usize = 4;
/// Reply-wait grace beyond the probe timeout (agent may reply just
/// after its own deadline). The effective wait is capped by the hub
/// pending TTL — see [`reply_wait`].
pub const REPLY_GRACE: Duration = Duration::from_secs(5);

/// Effective reply wait for one probe: probe timeout + grace,
/// capped at the hub pending TTL. When the agent budget exceeds
/// the TTL its reply arrives after the registry entry expired and
/// is dropped, surfacing as the same `409` timeout — production
/// wiring wanting the full budget must set `pending_ttl` above
/// `MAX_TIMEOUT_MS + REPLY_GRACE` (20s).
#[must_use]
pub(crate) fn reply_wait(timeout_ms: u32, pending_ttl: Duration) -> Duration {
    (Duration::from_millis(u64::from(timeout_ms)) + REPLY_GRACE).min(pending_ttl)
}

/// Headroom a diag job's own budget must leave inside the hub
/// pending TTL: a reply arriving after the registry entry expires
/// is dropped, so budgets that cannot fit (plus this grace for
/// the reply leg) are rejected up front with a validation error
/// instead of a misleading late timeout.
pub const PENDING_TTL_GRACE: Duration = Duration::from_secs(2);

/// Reject a diag job budget (`timeout_ms` / `duration_secs` leg,
/// probe-multiplied where the agent runs probes sequentially)
/// that exceeds `pending_ttl - PENDING_TTL_GRACE`.
pub(crate) fn validate_reply_budget(
    budget: Duration,
    pending_ttl: Duration,
    field: &'static str,
) -> Result<(), ApiError> {
    if budget > pending_ttl.saturating_sub(PENDING_TTL_GRACE) {
        let mut err = ApiError::new(
            ErrorCode::ValidationFailed,
            "diagnostic budget exceeds the hub pending-reply budget; \
             lower the requested duration/timeout or raise the hub pending TTL",
        );
        err.params.insert("field".to_owned(), field.to_owned());
        return Err(err);
    }
    Ok(())
}

/// Dispatcher seam: forwards one validated probe (payload 28) to the
/// probing node and awaits payload 29. Production impl is
/// [`HubDiagDispatcher`]; tests inject fakes. `principal` is the
/// authenticated subject id, used only for quota accounting.
#[async_trait]
pub trait DiagDispatcher: Send + Sync {
    async fn probe(
        &self,
        node_id: Uuid,
        req: ReachabilityProbeRequest,
        principal: DiagViewer,
    ) -> Result<ReachabilityProbeResult, ApiError>;
}

/// RAII in-flight counter token. Holds no lock: counts live in the
/// limiter, decremented on drop. Bounded map: entries are removed
/// when their count returns to zero.
pub struct DiagPermit {
    limiter: Arc<DiagInflightLimiter>,
    principal: Uuid,
}

impl Drop for DiagPermit {
    fn drop(&mut self) {
        self.limiter.release(self.principal);
    }
}

/// Two-tier in-flight limiter (global + per-subject) for diag probes.
pub struct DiagInflightLimiter {
    global: AtomicUsize,
    global_cap: usize,
    per_subject: Arc<DashMap<Uuid, usize>>,
    per_subject_cap: usize,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "counts-only summary debug by design"
)]
impl std::fmt::Debug for DiagInflightLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagInflightLimiter")
            .field("inflight", &self.global.load(Ordering::SeqCst))
            .field("global_cap", &self.global_cap)
            .field("per_subject_cap", &self.per_subject_cap)
            .finish()
    }
}

impl DiagInflightLimiter {
    #[must_use]
    pub fn new(global_cap: usize, per_subject_cap: usize) -> Self {
        Self {
            global: AtomicUsize::new(0),
            global_cap,
            per_subject: Arc::new(DashMap::new()),
            per_subject_cap,
        }
    }

    /// Acquire a permit or fail `429 RATE_LIMITED` (no queueing: light
    /// connectivity checks must not pile up synchronous HTTP workers).
    pub fn try_acquire(self: &Arc<Self>, principal: Uuid) -> Result<DiagPermit, ApiError> {
        let mut current = self.global.load(Ordering::SeqCst);
        loop {
            if current >= self.global_cap {
                return Err(rate_limited());
            }
            match self.global.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        // DashMap shard guard is held only for this synchronous
        // check-and-increment, never across an await.
        let mut slot = self.per_subject.entry(principal).or_insert(0);
        if *slot >= self.per_subject_cap {
            drop(slot);
            self.global.fetch_sub(1, Ordering::SeqCst);
            return Err(rate_limited());
        }
        *slot += 1;
        drop(slot);
        Ok(DiagPermit {
            limiter: self.clone(),
            principal,
        })
    }

    fn release(&self, principal: Uuid) {
        if let Some(mut slot) = self.per_subject.get_mut(&principal) {
            *slot = slot.saturating_sub(1);
            if *slot == 0 {
                drop(slot);
                self.per_subject
                    .remove_if(&principal, |_, count| *count == 0);
            }
        }
        self.global.fetch_sub(1, Ordering::SeqCst);
    }
}

fn rate_limited() -> ApiError {
    ApiError::new(ErrorCode::RateLimited, "too many probes in flight")
}

/// Production dispatcher over the hub pending registry:
/// payload 28 via `Hub::dispatch_with_pending` (256/8 burst caps
/// there), await payload 29, mapped per the module docs.
pub struct HubDiagDispatcher {
    hub: Arc<Hub>,
    limiter: Arc<DiagInflightLimiter>,
}

impl HubDiagDispatcher {
    #[must_use]
    pub fn new(hub: Arc<Hub>) -> Self {
        Self::with_caps(hub, MAX_INFLIGHT_GLOBAL, MAX_INFLIGHT_PER_SUBJECT)
    }

    #[must_use]
    pub fn with_caps(hub: Arc<Hub>, global_cap: usize, per_subject_cap: usize) -> Self {
        Self {
            hub,
            limiter: Arc::new(DiagInflightLimiter::new(global_cap, per_subject_cap)),
        }
    }

    /// Build over a caller-shared limiter (the panel router wires
    /// ONE limiter into both diag dispatchers so the global and
    /// per-subject caps bound all diag traffic jointly).
    #[must_use]
    pub fn with_limiter(hub: Arc<Hub>, limiter: Arc<DiagInflightLimiter>) -> Self {
        Self { hub, limiter }
    }
}

#[async_trait]
impl DiagDispatcher for HubDiagDispatcher {
    async fn probe(
        &self,
        node_id: Uuid,
        req: ReachabilityProbeRequest,
        principal: DiagViewer,
    ) -> Result<ReachabilityProbeResult, ApiError> {
        // Budget-vs-TTL validation first (request-time, before
        // any permit/registration): a probe timeout that cannot
        // fit inside the pending TTL (minus grace) can never
        // produce a reply — fail as validation, not fake timeout.
        validate_reply_budget(
            Duration::from_millis(u64::from(req.timeout_ms)),
            self.hub.limits().pending_ttl,
            "timeout_ms",
        )?;
        // Offline nodes fail before any pending registration, so
        // sequential probes of arbitrary UUIDs cannot exhaust the
        // shared registry (send failures after this check are
        // cleaned up inside `Hub::dispatch_with_pending`).
        if !self.hub.is_connected(node_id) {
            return Err(ApiError::not_found("agent node not connected"));
        }
        let _permit = self.limiter.try_acquire(principal.user_id)?;
        let expected_probe_id = req.probe_id.clone();
        // Fresh correlation per dispatch: the client probe_id is
        // not a registry key (concurrent reuse must not collide).
        let correlation_id = Uuid::new_v4().to_string();
        let wait = reply_wait(req.timeout_ms, self.hub.limits().pending_ttl);
        let (_msg_id, mut rx) = self.hub.dispatch_web_request(
            node_id,
            Payload::ReachabilityProbeRequest(req),
            &correlation_id,
            Some(principal),
        )?;
        await_probe_result(&mut rx, wait, &expected_probe_id).await
    }
}

fn conflict(reason: &'static str, message: &'static str) -> ApiError {
    let mut err = ApiError::new(ErrorCode::Conflict, message);
    err.params.insert("reason".to_owned(), reason.to_owned());
    err
}

/// Await one payload-29 reply: timeout/closed/malformed/mismatched
/// probe id all map to `409 CONFLICT` (frozen codes have no timeout
/// variant; hub `recv_pending` uses the same code).
async fn await_probe_result(
    rx: &mut mpsc::Receiver<ControlEnvelope>,
    wait: Duration,
    expected_probe_id: &str,
) -> Result<ReachabilityProbeResult, ApiError> {
    let envelope = match tokio::time::timeout(wait, rx.recv()).await {
        Ok(Some(envelope)) => envelope,
        Ok(None) => return Err(conflict("closed", "agent reply channel closed")),
        Err(_) => return Err(conflict("timeout", "agent did not reply in time")),
    };
    match envelope.payload {
        Some(Payload::ReachabilityProbeResult(result)) => {
            if result.probe_id == expected_probe_id {
                Ok(result)
            } else {
                Err(conflict(
                    "probe_mismatch",
                    "agent reply probe_id does not match request",
                ))
            }
        }
        _ => Err(conflict(
            "unexpected_payload",
            "agent reply is not a reachability result",
        )),
    }
}

/// Router with the full mount path; the dispatcher travels as an
/// axum `Extension`. Absent extension (assembly mistake) fails closed
/// `500` in the handler, never panics.
pub fn router(dispatcher: Arc<dyn DiagDispatcher>) -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/nodes/{node_id}/diag-reachability",
            post(probe_reachability),
        )
        .layer(Extension(dispatcher))
}

pub async fn probe_reachability(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Path(node_id): Path<Uuid>,
    dispatcher: Option<Extension<Arc<dyn DiagDispatcher>>>,
    Json(body): Json<ReachabilityProbeRequestDto>,
) -> Result<Json<ApiResponse<ReachabilityProbeResultDto>>, ApiError> {
    require_scope(&subject, SCOPE_DIAG_RUN)?;
    state
        .authorizer
        .authorize(&subject, AuthAction::Create, AuthResource::Diag, None)
        .await?;
    let req = validate_shape(&body)?;
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    let result = dispatcher.probe(node_id, req, (&subject).into()).await?;
    let probe_id = Uuid::parse_str(&result.probe_id)
        .map_err(|_| ApiError::internal("agent returned malformed probe result"))?;
    Ok(Json(ApiResponse::new(ReachabilityProbeResultDto {
        probe_id,
        reachable: result.reachable,
        latency_ms: result.latency_ms,
        resolved_ip: result.resolved_ip,
        error_message: result.error_message,
        dns_ms: (result.dns_ms > 0).then_some(result.dns_ms),
    })))
}

fn invalid(field: &'static str, message: &'static str) -> ApiError {
    let mut err = ApiError::new(ErrorCode::ValidationFailed, message);
    err.params.insert("field".to_owned(), field.to_owned());
    err
}

/// Shape-only validation (panel never resolves/connects; agent egress
/// re-validates authoritatively). `host` is forwarded verbatim:
/// agent `check_target` does exact string matching, so normalizing
/// here would manufacture false denials. Reject (not clamp) mirrors
/// agent `probe_timeout` semantics.
fn validate_shape(dto: &ReachabilityProbeRequestDto) -> Result<ReachabilityProbeRequest, ApiError> {
    // Mirror agent `require_valid_id`: bounded, non-blank, no controls.
    // A typed `Uuid` stringifies to 36 chars, so nil is the reachable
    // failure; the length/control checks keep the mirror explicit.
    let probe_id = dto.probe_id.to_string();
    if dto.probe_id.is_nil()
        || probe_id.len() > MAX_ID_LEN
        || probe_id.chars().any(char::is_control)
    {
        return Err(invalid("probe_id", "probe_id is invalid"));
    }
    // Validate on a bracket-stripped copy; send the original.
    let bare = dto
        .host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&dto.host);
    if dto.host.is_empty()
        || dto.host.len() > MAX_HOST_LEN + 2
        || dto
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || bare.is_empty()
        || !valid_target_host(bare)
    {
        return Err(invalid("host", "host is invalid"));
    }
    if !(1..=65_535).contains(&dto.port) {
        return Err(invalid("port", "port must be in 1..=65535"));
    }
    if !(1..=MAX_TIMEOUT_MS).contains(&dto.timeout_ms) {
        return Err(invalid("timeout_ms", "timeout_ms must be in 1..=15000"));
    }
    Ok(ReachabilityProbeRequest {
        probe_id,
        host: dto.host.clone(),
        port: dto.port,
        timeout_ms: dto.timeout_ms,
    })
}
