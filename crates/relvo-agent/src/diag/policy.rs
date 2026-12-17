//! Composite tunnel policy: delegates Echo to the reused `DiagEchoPolicy`
//! and throughput to the production [`DiagThroughputPolicy`] created here.
//! Both share the single `Arc<DiagnosticGate>` held by [`DiagState`], and
//! both take peer identity only from the accepted leg's
//! transport-authenticated `peer_node_id` — `None` (raw/CDN legs that cannot
//! authenticate a node) is denied fail-closed; a socket address or RV header
//! field never proves identity.
//!
//! Route facts (route decision, ingress/local node ids, throughput task id
//! and payload size) come from injected resolver closures over trusted local
//! enrolled state — never from frame or request contents.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use relvo_core::tunnel_server::TunnelPolicy;
use relvo_core::tunnel_server::diagnostic::AcceptedDiag;
use relvo_core::{CoreError, RouteDecision, TransportError};
use relvo_diag::reachability::{AuthenticatedLeg, DiagnosticScope};
use relvo_diag::tcping::DiagEchoPolicy;
use relvo_diag::throughput::ThroughputGrant;
use uuid::Uuid;

use super::DiagState;

/// Trusted local lookup for one accepted Echo leg: the segment's route
/// decision plus its `(ingress node, local node)` ids.
pub type DiagResolve =
    dyn Fn(&AcceptedDiag<'_>) -> Result<(RouteDecision, String, String), CoreError> + Send + Sync;

/// Trusted local lookup for one accepted throughput leg.
pub type ThroughputResolve =
    dyn Fn(&AcceptedDiag<'_>) -> Result<ThroughputBinding, CoreError> + Send + Sync;

/// Route facts for serving one throughput leg, resolved from enrolled local
/// state. `task_id` is the locally authorized task the grant is issued for;
/// it is never taken from the stream (the initiator's copy is checked
/// against it during `serve_throughput`). `payload_bytes: None` keeps the
/// grant default (32 KiB).
#[derive(Debug, Clone)]
pub struct ThroughputBinding {
    pub route: RouteDecision,
    pub ingress: String,
    pub local: String,
    pub task_id: String,
    pub payload_bytes: Option<u32>,
}

fn unauthenticated() -> CoreError {
    CoreError::Transport(TransportError::Auth(
        "diagnostic peer is not authenticated".into(),
    ))
}

fn denied(message: &str) -> CoreError {
    CoreError::PolicyDenied(message.to_owned())
}

/// Index of the directed edge `from -> to` in `route.hops`, mirroring the
/// edge derivation in `DiagnosticScope::bind_with_gate` (nodes are
/// `[ingress, hop0, hop1, ...]`). `Err` when the edge is not an enrolled hop.
pub(crate) fn edge_index(
    route: &RouteDecision,
    ingress: &str,
    from: Uuid,
    to: &str,
) -> Result<usize, CoreError> {
    let from_id: Uuid = ingress
        .parse()
        .map_err(|_| denied("invalid diagnostic ingress"))?;
    let to_id: Uuid = to
        .parse()
        .map_err(|_| denied("invalid diagnostic local node"))?;
    let mut nodes = vec![from_id];
    for hop in &route.hops {
        nodes.push(hop.node_id);
    }
    nodes
        .windows(2)
        .position(|pair| pair[0] == from && pair[1] == to_id)
        .ok_or_else(|| denied("diagnostic leg is not an enrolled hop"))
}

/// Production throughput [`TunnelPolicy`]: the serving analogue of the
/// diag crate's throughput test policy. Binds the scope through the node's
/// shared gate with the per-rule metrics, issues a one-shot
/// [`ThroughputGrant`] from the resolved local snapshot, and serves via
/// `serve_throughput` with `verified_peer` taken solely from
/// `AcceptedDiag::peer_node_id` (transport-authenticated identity).
pub struct DiagThroughputPolicy {
    state: Arc<DiagState>,
    resolve: Arc<ThroughputResolve>,
}

impl DiagThroughputPolicy {
    #[must_use]
    pub fn new(
        state: Arc<DiagState>,
        resolve: impl Fn(&AcceptedDiag<'_>) -> Result<ThroughputBinding, CoreError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            state,
            resolve: Arc::new(resolve),
        }
    }

    /// The shared gate this policy binds through (state holder identity).
    #[must_use]
    pub fn gate(&self) -> &Arc<relvo_diag::reachability::DiagnosticGate> {
        self.state.gate()
    }
}

impl TunnelPolicy for DiagThroughputPolicy {
    fn diagnostic_throughput<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let peer = diag.peer_node_id().ok_or_else(unauthenticated)?;
            self.state.admit_peer(peer)?;
            let binding = (self.resolve)(&diag)?;
            let metrics = self.state.metrics_for(binding.route.rule_id)?;
            let scope = DiagnosticScope::bind_with_gate(
                &binding.route,
                &binding.ingress,
                &binding.local,
                &peer.to_string(),
                AuthenticatedLeg::Incoming(diag.peer()),
                self.state.gate(),
                &metrics,
            )?;
            let hop_index = edge_index(&binding.route, &binding.ingress, peer, &binding.local)?;
            let grant = ThroughputGrant::new(
                &binding.task_id,
                &binding.route,
                &binding.ingress,
                hop_index,
            )?;
            let grant = match binding.payload_bytes {
                Some(bytes) => grant.with_payload_bytes(bytes)?,
                None => grant,
            };
            scope
                .serve_throughput(grant, diag, |leg| {
                    leg.peer_node_id()
                        .map(|id| id.to_string())
                        .ok_or_else(unauthenticated)
                })
                .await
        })
    }
}

/// Agent tunnel policy for diagnostics: delegates `diagnostic()` to the
/// reused [`DiagEchoPolicy`] and `diagnostic_throughput()` to
/// [`DiagThroughputPolicy`]. The runtime policy handles relay and egress
/// forwarding.
pub struct AgentDiagPolicy {
    state: Arc<DiagState>,
    echo: Arc<DiagEchoPolicy>,
    throughput: Arc<DiagThroughputPolicy>,
}

impl AgentDiagPolicy {
    #[must_use]
    pub fn new(
        state: Arc<DiagState>,
        echo_resolve: impl Fn(&AcceptedDiag<'_>) -> Result<(RouteDecision, String, String), CoreError>
        + Send
        + Sync
        + 'static,
        throughput_resolve: impl Fn(&AcceptedDiag<'_>) -> Result<ThroughputBinding, CoreError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let echo = Arc::new(DiagEchoPolicy::with_metrics_resolver(
            state.gate().clone(),
            {
                let state = state.clone();
                move |rule_id| state.metrics_for(rule_id)
            },
            echo_resolve,
        ));
        let throughput = Arc::new(DiagThroughputPolicy::new(state.clone(), throughput_resolve));
        Self {
            state,
            echo,
            throughput,
        }
    }

    /// The shared gate both delegated policies bind through.
    #[must_use]
    pub fn gate(&self) -> &Arc<relvo_diag::reachability::DiagnosticGate> {
        self.throughput.gate()
    }

    /// The reused echo policy (single shared gate, by construction).
    #[must_use]
    pub fn echo_policy(&self) -> &Arc<DiagEchoPolicy> {
        &self.echo
    }

    /// The production throughput policy.
    #[must_use]
    pub fn throughput_policy(&self) -> &Arc<DiagThroughputPolicy> {
        &self.throughput
    }
}

impl TunnelPolicy for AgentDiagPolicy {
    fn diagnostic<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        // Fail closed without a transport-authenticated peer, then apply
        // the per-principal tier before delegating to `DiagEchoPolicy`
        // (which itself enforces the shared gate, per-rule metrics, and
        // peer re-proof). Mirrors throughput serving admission.
        Box::pin(async move {
            let peer = diag.peer_node_id().ok_or_else(unauthenticated)?;
            self.state.admit_peer(peer)?;
            self.echo.diagnostic(diag).await
        })
    }

    fn diagnostic_throughput<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        self.throughput.diagnostic_throughput(diag)
    }
}
