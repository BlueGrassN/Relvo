//! Static multi-hop loop validation: pure, deterministic,
//! no I/O and **no DNS resolution** — endpoints are only normalized
//! (shared `relvo_core::dns::normalize_target_host` on the host part;
//! tunnel ingress never resolves names).
//!
//! Community bound: at most 3 segments / 4 pinned nodes
//! (`MAX_STATIC_HOPS = 3`). The panel checks the complete topology.
//! The engine receives a single outgoing edge. The route service checks this
//! before persisting `ROUTE.hops_json`; the data-plane `hop_ttl`
//! remains the runtime backstop and is only cross-checked here.

pub mod graph;
mod normalize;

pub use graph::check_directed_edges;

use std::collections::HashSet;

pub(crate) use normalize::normalize_endpoint;
use relvo_core::{ResolvedHop, RouteDecision};
use thiserror::Error;
use uuid::Uuid;

/// Maximum static hop segments in a community route.
pub const MAX_STATIC_HOPS: usize = 3;
/// Default data-plane hop TTL (parity with `relvo_transport`).
pub const DEFAULT_HOP_TTL: u8 = 8;
/// Maximum accepted `via_endpoint` length (core engine parity).
pub const MAX_VIA_ENDPOINT_LEN: usize = 512;

/// One logical hop to validate; mirrors `relvo_core::ResolvedHop`
/// minus secret/kernel fields. Build via `From<&ResolvedHop>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopEdge {
    /// Pinned node identity. Standalone, unassigned connections have no node.
    pub node_id: Uuid,
    /// Tunnel scheme string (`tls|wss|raw|cdn_wss|...`); carried for
    /// reporting, not interpreted here (engine validates schemes).
    pub scheme: String,
    /// Listen/dial endpoint (`host:port`); normalized before compare.
    pub endpoint: String,
    /// Physical dial endpoint used to reach this hop, if any.
    pub via_endpoint: Option<String>,
}

impl From<&ResolvedHop> for HopEdge {
    fn from(hop: &ResolvedHop) -> Self {
        Self {
            node_id: hop.node_id,
            scheme: hop.scheme.clone(),
            endpoint: hop.endpoint.clone(),
            via_endpoint: hop.via_endpoint.clone(),
        }
    }
}

impl From<ResolvedHop> for HopEdge {
    fn from(hop: ResolvedHop) -> Self {
        Self {
            node_id: hop.node_id,
            scheme: hop.scheme,
            endpoint: hop.endpoint,
            via_endpoint: hop.via_endpoint,
        }
    }
}

/// Vertex identity in a validated path: a pinned node plus its
/// normalized endpoint (`A:p`). For nil-node hops
/// the normalized endpoint alone is the identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LoopVertex {
    /// Pinned node (`Uuid::nil()` for nil-node hops).
    pub node_id: Uuid,
    /// Normalized endpoint; empty only in generic-graph reports.
    pub endpoint: String,
}

/// The route service maps `SelfLoop`/`Cycle` to
/// `ErrorCode::LoopDetected` (409) and the rest to validation (400).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LoopError {
    /// A hop repeats its immediate predecessor (or dials itself).
    #[error("self-loop at node {0:?}")]
    SelfLoop(LoopVertex),
    /// A vertex repeats non-adjacently; path in traversal order.
    #[error("cycle detected: {0:?}")]
    Cycle(Vec<LoopVertex>),
    /// More than `MAX_STATIC_HOPS` segments.
    #[error("too many hops: {0} (max {MAX_STATIC_HOPS})")]
    TooManyHops(usize),
    /// `hop_ttl` is `0` or smaller than the hop count.
    #[error("hop_ttl exhausted")]
    HopTtlExhausted,
    /// Hop endpoint was empty/whitespace.
    #[error("empty endpoint at hop {hop_index}")]
    EmptyEndpoint {
        /// Zero-based hop position.
        hop_index: usize,
    },
    /// `via_endpoint` was blank or over the length cap.
    #[error("invalid via_endpoint {0:?}")]
    InvalidViaEndpoint(String),
}

fn cycle_from(history: &[LoopVertex], at: usize, vertex: &LoopVertex) -> LoopError {
    let mut cycle: Vec<LoopVertex> = history[at..].to_vec();
    cycle.push(vertex.clone());
    LoopError::Cycle(cycle)
}

/// Validate one route's hop chain, optionally seeding the path with
/// the local ingress vertex (`ingress_node` + its listen endpoint).
///
/// Vertex identity (in order): the optional ingress vertex, then each
/// hop. Rejection rules, first match wins:
/// - over 3 hops, or `hop_ttl == 0` / `hop_ttl < hops.len()`;
/// - empty endpoint, or blank/over-512 `via_endpoint`;
/// - non-nil node repeated anywhere (core distinctness rule — covers
///   `A:p -> A:p`, `A -> A` on different ports, and `A -> B -> A`);
/// - exact `(node, endpoint)` repeated (covers nil-node endpoint
///   identity, e.g. two raw hops to the same normalized endpoint);
/// - `via_endpoint` is the predecessor's physical dial address for
///   reaching this hop: `via == own endpoint` is a direct dial and is
///   valid; a via equal to any earlier vertex's endpoint — including
///   the ingress endpoint, so a first (or later) hop dialing back
///   through ingress is caught — closes a physical `Cycle`.
///
/// Adjacent repeats report `SelfLoop`, non-adjacent `Cycle`. Two
/// **distinct non-nil** nodes sharing one endpoint string are allowed
/// (distinct pinned identities; the engine's runtime peer check
/// governs). An empty hop list (direct route) is always valid. A
/// blank `ingress_endpoint` is treated as unknown (same as `None`);
/// either ingress input may be `None` independently, in which case
/// only the other half seeds the ingress vertex.
pub fn check_route_hops_with_ingress(
    ingress_node: Option<Uuid>,
    ingress_endpoint: Option<&str>,
    hops: &[HopEdge],
    hop_ttl: u8,
) -> Result<(), LoopError> {
    check_bounded_path(
        ingress_node,
        ingress_endpoint,
        hops,
        hop_ttl,
        MAX_STATIC_HOPS,
    )
}

pub(crate) fn check_bounded_path(
    ingress_node: Option<Uuid>,
    ingress_endpoint: Option<&str>,
    hops: &[HopEdge],
    hop_ttl: u8,
    limit: usize,
) -> Result<(), LoopError> {
    if hops.len() > limit {
        return Err(LoopError::TooManyHops(hops.len()));
    }
    if hops.is_empty() {
        return Ok(());
    }
    if hop_ttl == 0 || usize::from(hop_ttl) < hops.len() {
        return Err(LoopError::HopTtlExhausted);
    }

    let mut history: Vec<LoopVertex> = Vec::with_capacity(hops.len() + 1);
    let ingress_endpoint = match ingress_endpoint {
        Some(endpoint) if !endpoint.trim().is_empty() => Some(normalize_endpoint(endpoint)),
        _ => None,
    };
    if ingress_node.is_some() || ingress_endpoint.is_some() {
        history.push(LoopVertex {
            node_id: ingress_node.unwrap_or_default(),
            endpoint: ingress_endpoint.unwrap_or_default(),
        });
    }
    let mut seen_nodes: HashSet<Uuid> = history.iter().map(|v| v.node_id).collect();

    for (hop_index, hop) in hops.iter().enumerate() {
        if hop.endpoint.trim().is_empty() {
            return Err(LoopError::EmptyEndpoint { hop_index });
        }
        let vertex = LoopVertex {
            node_id: hop.node_id,
            endpoint: normalize_endpoint(if matches!(hop.scheme.as_str(), "wss" | "cdn_wss") {
                hop.endpoint.split('/').next().unwrap_or_default()
            } else {
                &hop.endpoint
            }),
        };
        if let Some(via) = &hop.via_endpoint {
            if via.trim().is_empty() || via.len() > MAX_VIA_ENDPOINT_LEN {
                return Err(LoopError::InvalidViaEndpoint(via.clone()));
            }
            let via_norm = normalize_endpoint(via);
            if let Some(at) = history
                .iter()
                .position(|h| !h.endpoint.is_empty() && h.endpoint == via_norm)
            {
                return Err(cycle_from(&history, at, &vertex));
            }
        }
        if vertex.node_id != Uuid::nil() && seen_nodes.contains(&vertex.node_id) {
            let at = match history.iter().position(|h| h.node_id == vertex.node_id) {
                Some(at) => at,
                None => history.len(),
            };
            if at + 1 == history.len() {
                return Err(LoopError::SelfLoop(vertex));
            }
            return Err(cycle_from(&history, at.min(history.len()), &vertex));
        }
        if let Some(at) = history.iter().position(|h| h == &vertex) {
            if at + 1 == history.len() {
                return Err(LoopError::SelfLoop(vertex));
            }
            return Err(cycle_from(&history, at, &vertex));
        }
        if vertex.node_id != Uuid::nil() {
            seen_nodes.insert(vertex.node_id);
        }
        history.push(vertex);
    }
    Ok(())
}

/// Check a core route with its ingress endpoint seeded when known.
/// Credentials stay out of the adapted hop list.
pub fn check_route_decision_with_ingress(
    route: &RouteDecision,
    ingress_node: Option<Uuid>,
    ingress_endpoint: Option<&str>,
    hop_ttl: u8,
) -> Result<(), LoopError> {
    let hops: Vec<HopEdge> = route.hops.iter().map(HopEdge::from).collect();
    check_route_hops_with_ingress(ingress_node, ingress_endpoint, &hops, hop_ttl)
}
