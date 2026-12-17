//! Agent-side diagnostic integration.
//!
//! Holds exactly ONE shared [`DiagnosticGate`] per node and passes that same
//! gate to every `bind_with_gate` call (see the `relvo-diag` crate contract):
//! echo serving, throughput serving, and every job leg share it, so mutual
//! exclusion and cooldown are node-wide, never per-scope or per-connection.
//!
//! The caller supplies route resolvers, per-rule metrics, the transport
//! registry, `DnsResolver`, `EgressPolicy`, and the control-envelope sink.
//! This keeps diagnostics independent of the connection and runtime modules.
//!
//! The global [`DiagnosticGate`] works alongside a bounded cooldown map
//! keyed by peer node ID (see [`PerPrincipalCooldown`]).
//! A leg whose transport did not authenticate a peer node id
//! (`peer_node_id() == None`, e.g. raw/CDN) is denied diagnostics fail-closed:
//! a socket address or an RV header field never proves identity.

pub mod grant;
pub mod jobs;
pub mod policy;
pub mod ring;

use std::collections::{HashMap, VecDeque};
use std::num::NonZeroU8;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use relvo_core::CoreError;
use relvo_core::metrics::RuleMetrics;
use relvo_diag::matrix::MatrixProbe;
use relvo_diag::reachability::DiagnosticGate;
use relvo_diag::tcping::TcpingProbe;
use relvo_proto::v1::ControlEnvelope;
use uuid::Uuid;

pub use grant::issue_throughput_grant;
pub use jobs::{DiagJobs, DialLeg, dialer_for_registry};
pub use policy::{AgentDiagPolicy, DiagThroughputPolicy, ThroughputBinding};

/// Destination for control envelopes emitted by diagnostic jobs. The
/// connection layer provides the production sink. The `Fn` bound lets
/// callers share an `Arc<DiagSink>`. Callers with an `FnMut` capture
/// must provide their own lock.
pub type DiagSink = dyn Fn(ControlEnvelope) + Send + Sync;

/// Correlation context copied from the caller's request envelope.
///
/// Diagnostic replies set `correlation_id` to the request's correlation
/// ID, falling back to its `msg_id`. They also set `reply_to` to the
/// request's `msg_id` (see `docs/protocol.md` §4.1.2).
#[derive(Debug, Clone, Default)]
pub struct ReplyContext {
    pub correlation_id: String,
    pub reply_to: String,
}

impl ReplyContext {
    #[must_use]
    pub fn from_envelope(envelope: &ControlEnvelope) -> Self {
        Self {
            correlation_id: if envelope.correlation_id.is_empty() {
                envelope.msg_id.clone()
            } else {
                envelope.correlation_id.clone()
            },
            reply_to: envelope.msg_id.clone(),
        }
    }

    /// Wrap a payload in a fresh envelope carrying this correlation context.
    #[must_use]
    pub fn envelope(&self, payload: relvo_proto::v1::control_envelope::Payload) -> ControlEnvelope {
        ControlEnvelope {
            msg_id: Uuid::new_v4().to_string(),
            sent_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
            correlation_id: self.correlation_id.clone(),
            reply_to: self.reply_to.clone(),
            payload: Some(payload),
            ..Default::default()
        }
    }
}

fn denied(message: &str) -> CoreError {
    CoreError::PolicyDenied(message.to_owned())
}

/// Bounded per-principal (peer node id) diagnostic cooldown: the second
/// tier on top of the global [`DiagnosticGate`], so one enrolled node cannot
/// starve the diagnostic lock for every other principal. At most
/// `capacity` principals are remembered; when full, the oldest entry is
/// evicted (its next probe is admitted) — the map never grows unboundedly.
#[derive(Debug)]
pub struct PerPrincipalCooldown {
    last_admitted: Mutex<HashMap<Uuid, Instant>>,
    insertion_order: Mutex<VecDeque<Uuid>>,
    cooldown: Duration,
    capacity: usize,
}

impl PerPrincipalCooldown {
    #[must_use]
    pub fn new(cooldown: Duration, capacity: usize) -> Self {
        Self {
            last_admitted: Mutex::new(HashMap::new()),
            insertion_order: Mutex::new(VecDeque::new()),
            cooldown,
            capacity: capacity.max(1),
        }
    }

    /// Number of principals currently remembered (bounded by capacity).
    #[must_use]
    pub fn len(&self) -> usize {
        self.last_admitted.lock().map_or(0, |map| map.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Admit `peer` if its cooldown has elapsed, recording this admission.
    /// Returns `PolicyDenied` while cooling down, or on internal lock
    /// poisoning (fail closed, never silently admit).
    pub fn admit(&self, peer: Uuid, now: Instant) -> Result<(), CoreError> {
        let mut map = self
            .last_admitted
            .lock()
            .map_err(|_| denied("diagnostic cooldown state unavailable"))?;
        if let Some(last) = map.get(&peer)
            && now.duration_since(*last) < self.cooldown
        {
            return Err(denied("diagnostic per-principal cooldown active"));
        }
        let is_new = !map.contains_key(&peer);
        map.insert(peer, now);
        if is_new && map.len() > self.capacity {
            if let Ok(mut order) = self.insertion_order.lock() {
                order.push_back(peer);
                // Evict oldest admissions until back within capacity.
                while map.len() > self.capacity {
                    match order.pop_front() {
                        Some(oldest) => {
                            map.remove(&oldest);
                        }
                        None => break,
                    }
                }
            }
        } else if is_new && let Ok(mut order) = self.insertion_order.lock() {
            order.push_back(peer);
        }
        Ok(())
    }
}

/// Single-node diagnostic state: the one shared gate, the matrix probe, the
/// per-rule metrics registry, and the per-principal cooldown.
///
/// Construct once per node and share (`Arc<DiagState>`) between the tunnel
/// policy and the job executor. [`DiagState::gate`] always returns the same
/// `Arc`; [`DiagState::metrics_for`] returns one stable `Arc<RuleMetrics>`
/// per enrolled rule id. Echo serving resolves metrics per rule through
/// `DiagEchoPolicy::with_metrics_resolver` over this registry (as do
/// throughput serving and jobs); [`DiagState::default_metrics`] remains a
/// shared fallback arc for integrators using the single-arc constructor.
// No derived `Debug`: `DiagnosticGate` is not `Debug`; identity is by `Arc`.
pub struct DiagState {
    gate: Arc<DiagnosticGate>,
    matrix: Mutex<MatrixProbe>,
    metrics_by_rule: Mutex<HashMap<Uuid, Arc<RuleMetrics>>>,
    default_metrics: Arc<RuleMetrics>,
    principal_cooldown: PerPrincipalCooldown,
}

/// Default per-principal cooldown applied on top of the global gate.
pub const DEFAULT_PRINCIPAL_COOLDOWN: Duration = Duration::from_secs(5);
/// Default bound on remembered principals in the per-principal cooldown.
pub const DEFAULT_PRINCIPAL_CAPACITY: usize = 1024;
/// Default matrix retention/capacity when the caller supplies neither.
const DEFAULT_MATRIX_CAPACITY: Option<NonZeroU8> = NonZeroU8::new(64);
const DEFAULT_MATRIX_RETENTION: Duration = Duration::from_secs(600);

impl Default for DiagState {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagState {
    /// Production state: shared gate with the default 500 ms cooldown.
    #[must_use]
    pub fn new() -> Self {
        Self::with_gate(Arc::new(DiagnosticGate::new()))
    }

    /// State around a caller-built gate (tests use a zero gate cooldown so
    /// repeated probes do not sleep; production uses [`Self::new`]).
    #[must_use]
    pub fn with_gate(gate: Arc<DiagnosticGate>) -> Self {
        Self {
            gate,
            matrix: Mutex::new(MatrixProbe::new(
                DEFAULT_MATRIX_CAPACITY.unwrap_or(NonZeroU8::MIN),
                DEFAULT_MATRIX_RETENTION,
            )),
            metrics_by_rule: Mutex::new(HashMap::new()),
            default_metrics: Arc::new(RuleMetrics::default()),
            principal_cooldown: PerPrincipalCooldown::new(
                DEFAULT_PRINCIPAL_COOLDOWN,
                DEFAULT_PRINCIPAL_CAPACITY,
            ),
        }
    }

    /// The node's single shared gate. Every policy and job leg binds through
    /// this exact `Arc`.
    #[must_use]
    pub fn gate(&self) -> &Arc<DiagnosticGate> {
        &self.gate
    }

    /// Shared fallback metrics arc (single-arc constructor integrators).
    #[must_use]
    pub fn default_metrics(&self) -> &Arc<RuleMetrics> {
        &self.default_metrics
    }

    /// Stable per-rule metrics arc, created on first use. Rules come from
    /// the enrolled route snapshot (finite), so this registry is bounded by
    /// the enrolled rule set, not by wire input.
    pub fn metrics_for(&self, rule_id: Uuid) -> Result<Arc<RuleMetrics>, CoreError> {
        let mut map = self
            .metrics_by_rule
            .lock()
            .map_err(|_| denied("diagnostic metrics state unavailable"))?;
        Ok(map
            .entry(rule_id)
            .or_insert_with(|| Arc::new(RuleMetrics::default()))
            .clone())
    }

    /// Release this enrollment's index entry. Existing jobs keep their own
    /// Arc while the sampler drains it under the original billing identity.
    pub(crate) fn detach_metrics(&self, id: Uuid) -> Option<Arc<RuleMetrics>> {
        self.metrics_by_rule
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id)
    }

    /// The bounded per-principal cooldown (second quota tier).
    #[must_use]
    pub fn principal_cooldown(&self) -> &PerPrincipalCooldown {
        &self.principal_cooldown
    }

    /// Admit one diagnostic attempt for `peer` under the per-principal tier
    /// (the global gate tier is enforced by the scope permit itself).
    pub fn admit_peer(&self, peer: Uuid) -> Result<(), CoreError> {
        self.principal_cooldown.admit(peer, Instant::now())
    }

    /// Record one completed echo leg in the matrix probe.
    pub fn record_probe(&self, probe: TcpingProbe) -> Result<(), CoreError> {
        let mut matrix = self
            .matrix
            .lock()
            .map_err(|_| denied("diagnostic matrix state unavailable"))?;
        matrix.record(probe);
        Ok(())
    }

    /// Number of live matrix rows (bounded by matrix capacity/retention).
    #[must_use]
    pub fn matrix_row_count(&self) -> usize {
        self.matrix.lock().map_or(0, |matrix| matrix.rows().count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_context_backfills_correlation_and_reply_to() {
        let request = ControlEnvelope {
            msg_id: "msg-1".into(),
            correlation_id: "corr-1".into(),
            ..Default::default()
        };
        let ctx = ReplyContext::from_envelope(&request);
        assert_eq!(ctx.correlation_id, "corr-1");
        assert_eq!(ctx.reply_to, "msg-1");
        let bare = ControlEnvelope {
            msg_id: "msg-2".into(),
            ..Default::default()
        };
        let ctx = ReplyContext::from_envelope(&bare);
        assert_eq!(ctx.correlation_id, "msg-2");
        assert_eq!(ctx.reply_to, "msg-2");
    }

    #[test]
    fn principal_cooldown_denies_within_window_and_recovers() {
        let cooldown = PerPrincipalCooldown::new(Duration::from_secs(5), 4);
        let peer = Uuid::nil();
        let other = Uuid::from_u128(7);
        let start = Instant::now();
        assert!(cooldown.admit(peer, start).is_ok());
        assert!(
            cooldown
                .admit(peer, start + Duration::from_secs(1))
                .is_err()
        );
        // A different principal is unaffected by the first one's cooldown.
        assert!(
            cooldown
                .admit(other, start + Duration::from_secs(1))
                .is_ok()
        );
        assert!(cooldown.admit(peer, start + Duration::from_secs(6)).is_ok());
    }

    #[test]
    fn principal_cooldown_evicts_oldest_and_stays_bounded() {
        let cooldown = PerPrincipalCooldown::new(Duration::from_secs(60), 2);
        let start = Instant::now();
        for n in 0..5_u128 {
            let peer = Uuid::from_u128(n);
            assert!(cooldown.admit(peer, start).is_ok());
            assert!(cooldown.len() <= 2, "unbounded growth");
        }
        assert_eq!(cooldown.len(), 2);
        // The evicted first principal is admitted again (oldest evicted).
        assert!(cooldown.admit(Uuid::from_u128(0), start).is_ok());
    }

    #[test]
    fn metrics_for_is_stable_per_rule_and_distinct_across_rules() {
        let state = DiagState::with_gate(Arc::new(DiagnosticGate::with_cooldown(Duration::ZERO)));
        let a = state.metrics_for(Uuid::from_u128(1)).unwrap();
        let a2 = state.metrics_for(Uuid::from_u128(1)).unwrap();
        let b = state.metrics_for(Uuid::from_u128(2)).unwrap();
        assert!(Arc::ptr_eq(&a, &a2));
        assert!(!Arc::ptr_eq(&a, &b));
    }
}
