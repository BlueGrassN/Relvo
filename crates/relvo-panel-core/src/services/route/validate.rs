//! Route save-time validation: existence/role checks,
//! matcher + scalar validation, SSRF literal check, loop check
//! seeded with the ingress endpoint resolved from the DB, quota caps,
//! and aggregated port-conflict checks — all inside the caller's txn.

use sea_orm::{ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use super::endpoint::{ingress_endpoint_of, node_groups};
use super::model::{RouteInput, expanded_ports};
use super::ports::{
    ExistingRoute, IngressScope, candidate_nodes, check_route, load_existing, reservation,
    resolve_for_nodes, workspace_usage,
};
use super::scalars::{validate_hops_shape, validate_scalars, validate_targets};
use super::{Capabilities, direct, streams};
use crate::dto::enums::{NodeGroupRole, NodeOrigin, Protocol};
use crate::entity::{node, node_group, node_group_member, route, workspace};
use crate::error::{ApiError, ErrorCode};
use crate::services::loop_check::{
    DEFAULT_HOP_TTL, HopEdge, LoopError, check_route_hops_with_ingress,
};
use crate::services::quota::{QuotaService, conflict, map_db, not_found, validation, with_params};

pub struct Prepared {
    pub(super) scope: IngressScope,
    pub egress_group_ids: Vec<Uuid>,
    pub new_expanded: i64,
}

fn map_loop_error(err: LoopError) -> ApiError {
    match err {
        LoopError::SelfLoop(vertex) => with_params(
            ErrorCode::LoopDetected,
            "route hop loop detected",
            [("cycle".into(), vertex.node_id.to_string())],
        ),
        LoopError::Cycle(cycle) => {
            let text = cycle
                .iter()
                .map(|v| format!("{}@{}", v.node_id, v.endpoint))
                .collect::<Vec<_>>()
                .join(";");
            with_params(
                ErrorCode::LoopDetected,
                "route hop loop detected",
                [("cycle".into(), text)],
            )
        }
        LoopError::TooManyHops(n) => with_params(
            ErrorCode::ValidationFailed,
            "too many hops",
            [
                ("field".into(), "hops".into()),
                ("hops".into(), n.to_string()),
            ],
        ),
        LoopError::HopTtlExhausted => validation("hops", "hop_ttl exhausted"),
        LoopError::EmptyEndpoint { hop_index } => validation(
            "hops.endpoint",
            format!("empty endpoint at hop {hop_index}"),
        ),
        LoopError::InvalidViaEndpoint(via) => with_params(
            ErrorCode::ValidationFailed,
            "invalid via_endpoint",
            [
                ("field".into(), "hops.via_endpoint".into()),
                ("via_endpoint".into(), via),
            ],
        ),
    }
}

/// Loop check seeded per ingress candidate. Pinned: the pinned
/// node's DB endpoint must resolve (else validation). Unpinned: every
/// ingress-group member seeds (node + endpoint when resolvable, node
/// alone otherwise — still rejecting hop-node==member), in id order;
/// no resolvable endpoint at all is a validation failure.
fn check_loops(
    candidates: &[node::Model],
    pinned: bool,
    edges: &[HopEdge],
) -> Result<(), ApiError> {
    if edges.is_empty() {
        return Ok(());
    }
    if pinned {
        let model = candidates
            .first()
            .ok_or_else(|| validation("hops.endpoint", "pinned ingress node missing"))?;
        let endpoint = ingress_endpoint_of(model).ok_or_else(|| {
            validation(
                "hops.endpoint",
                "ingress endpoint cannot be resolved for pinned node",
            )
        })?;
        return check_route_hops_with_ingress(
            Some(model.id),
            Some(endpoint.as_str()),
            edges,
            DEFAULT_HOP_TTL,
        )
        .map_err(map_loop_error);
    }
    let mut sorted: Vec<node::Model> = candidates.to_vec();
    sorted.sort_by_key(|m| m.id);
    let mut any_endpoint = false;
    for model in &sorted {
        let endpoint = ingress_endpoint_of(model);
        if endpoint.is_some() {
            any_endpoint = true;
        }
        check_route_hops_with_ingress(Some(model.id), endpoint.as_deref(), edges, DEFAULT_HOP_TTL)
            .map_err(map_loop_error)?;
    }
    if !any_endpoint {
        return Err(validation(
            "hops.endpoint",
            "no ingress member endpoint can be resolved",
        ));
    }
    Ok(())
}

/// Resolve the ingress group, verify its role and pinned membership,
/// then hold the ingress node locks until the route write commits.
async fn resolve_ingress<C: ConnectionTrait>(
    conn: &C,
    input: &mut RouteInput,
) -> Result<(node_group::Model, Vec<node::Model>), ApiError> {
    // Ingress group: explicit, else derived from pinned membership.
    if input.ingress_group_id.is_none()
        && let Some(pinned) = input.pinned_ingress_node_id
    {
        let groups = node_groups(conn, pinned).await?;
        input.ingress_group_id = groups
            .iter()
            .find(|(_, role)| matches!(role.as_str(), "ingress" | "hybrid"))
            .map(|(id, _)| *id);
    }
    let ingress_group_id = input
        .ingress_group_id
        .ok_or_else(|| validation("ingress_group_id", "ingress_group_id is required"))?;
    let mut query = node_group::Entity::find_by_id(ingress_group_id);
    if conn.get_database_backend() == DbBackend::Postgres {
        query = query.lock_shared();
    }
    let group = query
        .one(conn)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("node_group", ingress_group_id))?;
    let group_role: NodeGroupRole = serde_json::from_str(&format!("\"{}\"", group.role))
        .map_err(|_| validation("ingress_group_id", "unknown node group role"))?;
    if !matches!(group_role, NodeGroupRole::Ingress | NodeGroupRole::Hybrid) {
        return Err(validation(
            "ingress_group_id",
            "group is not an ingress group",
        ));
    }

    // For direct failover this group is also the outbound placement.
    // Cover DNS names too, since resolution only happens on the node.
    if input.targets.len() > 1
        && input.targets.iter().any(|target| target.allow_private_lan)
        && (!group.allow_private_targets || input.guard.block_ssrf_private)
    {
        return Err(ApiError::new(
            ErrorCode::SsrfBlocked,
            "private direct targets are forbidden by group or guard",
        ));
    }

    let candidates = candidate_nodes(conn, ingress_group_id, input.pinned_ingress_node_id).await?;
    if let Some(pinned) = input.pinned_ingress_node_id {
        if candidates.is_empty() {
            return Err(not_found("node", pinned));
        }
        let members = node_group_member::Entity::find()
            .filter(node_group_member::Column::NodeId.eq(pinned))
            .filter(node_group_member::Column::GroupId.eq(ingress_group_id))
            .one(conn)
            .await
            .map_err(map_db)?;
        if members.is_none() {
            return Err(validation(
                "pinned_ingress_node_id",
                "pinned node is not a member of the ingress group",
            ));
        }
    }
    Ok((group, candidates))
}

fn hop_edges(input: &RouteInput) -> Vec<HopEdge> {
    input
        .hops
        .iter()
        .map(|h| HopEdge {
            node_id: h.node_id,
            scheme: h.scheme.clone(),
            endpoint: h.endpoint.clone(),
            via_endpoint: if h.via_endpoint.trim().is_empty() {
                None
            } else {
                Some(h.via_endpoint.clone())
            },
        })
        .collect()
}

/// Apply the same port expansion and authentication rules as the agent after
/// allocation. A mapped port of 25 is always rejected by direct IP validation,
/// TCP resolution and signed receivers, even without the optional guard flag.
pub(super) fn check_runtime_shape(input: &RouteInput) -> Result<(), ApiError> {
    if input
        .hops
        .iter()
        .any(|hop| streams::native_scheme(hop) && hop.tunnel_credential.is_some())
    {
        return Err(validation(
            "hops.tunnel_credential",
            "signed TLS and WSS tunnels require certificate-only authentication",
        ));
    }
    let rule = relvo_proto::v1::RuleSpec {
        listen_port_start: input.listen_port_start,
        listen_port_end: input.listen_port_end,
        port_map_mode: crate::hub::snapshot_map::port_map(input.port_map_mode),
        ..Default::default()
    };
    for target in &input.targets {
        let ports = relvo_core::port_range::expand_rule_ports(&rule, target.port, 256)
            .map_err(|_| validation("targets.port", "mapped target ports must be in 1..=65535"))?;
        if ports.iter().any(|&(_, port)| port == 25) {
            return Err(validation(
                "targets.port",
                "mapped target port 25 is blocked",
            ));
        }
    }
    Ok(())
}

async fn check_external_ref<C: ConnectionTrait>(
    conn: &C,
    input: &RouteInput,
    exclude_id: Option<Uuid>,
) -> Result<(), ApiError> {
    // Duplicate external_ref within the workspace.
    if let Some(ext) = &input.external_ref {
        let dup = route::Entity::find()
            .filter(route::Column::WorkspaceId.eq(input.workspace_id))
            .filter(route::Column::ExternalRef.eq(ext.clone()))
            .all(conn)
            .await
            .map_err(map_db)?;
        if dup.iter().any(|m| Some(m.id) != exclude_id) {
            return Err(conflict("route external_ref already exists in workspace"));
        }
    }
    Ok(())
}

async fn admission_workspace<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
) -> Result<workspace::Model, ApiError> {
    // Two different ingress nodes can consume the last workspace slot.
    // Serialize quota admission before taking node locks and refreshing
    // listeners. NO KEY UPDATE still allows unrelated foreign-key checks.
    let mut query = workspace::Entity::find_by_id(id);
    if conn.get_database_backend() == DbBackend::Postgres {
        query = query.lock(sea_orm::sea_query::LockType::NoKeyUpdate);
    }
    query
        .one(conn)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("workspace", id))
}

/// Validate + resolve an input in-place (ports, group derivation).
/// `existing` is the panel-wide route snapshot loaded by the caller.
pub async fn prepare<C: ConnectionTrait>(
    conn: &C,
    input: &mut RouteInput,
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
) -> Result<Prepared, ApiError> {
    prepare_with_capabilities(conn, input, existing, exclude_id, &Capabilities::default()).await
}

/// All mutation paths use the capability installed on their own `AppState`.
/// Standalone callers of `prepare` retain the single-target default.
pub(crate) async fn prepare_with_capabilities<C: ConnectionTrait>(
    conn: &C,
    input: &mut RouteInput,
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
    capabilities: &Capabilities,
) -> Result<Prepared, ApiError> {
    prepare_listener(conn, input, existing, exclude_id, capabilities, None).await
}

async fn normalize_route<C: ConnectionTrait>(
    conn: &C,
    input: &mut RouteInput,
    capabilities: &Capabilities,
) -> Result<bool, ApiError> {
    if input.hops.iter().any(|hop| hop.origin == NodeOrigin::Peer) {
        return Err(validation("hops", "peer routes require a separate binding"));
    }
    validate_scalars(input)?;
    if input.targets.len() > 1 {
        direct::normalize(input, capabilities.selector.as_deref())?;
    } else {
        validate_targets(input)?;
    }
    let weighted = super::weighted::requested(input);
    if weighted {
        let enabled = capabilities.streams.weighted_tls && capabilities.selector.is_some();
        super::weighted::authorize(conn, input, enabled).await?;
    }
    let assigned = streams::normalize(input, capabilities.streams)?;
    validate_hops_shape(input)?;
    Ok(assigned || weighted)
}

pub(super) async fn prepare_listener<C: ConnectionTrait>(
    conn: &C,
    input: &mut RouteInput,
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
    capabilities: &Capabilities,
    batch: Option<&mut super::batch::listeners::Listeners>,
) -> Result<Prepared, ApiError> {
    let assigned = normalize_route(conn, input, capabilities).await?;

    // Dedupe trusted proxies preserving order.
    let mut seen = std::collections::HashSet::new();
    input.trusted_proxies.retain(|v| seen.insert(v.clone()));

    let workspace = admission_workspace(conn, input.workspace_id).await?;
    let signed_udp = streams::udp_mux_eligible(input);
    if !input.hops.is_empty() && input.protocol != Protocol::Tcp && !signed_udp {
        return Err(with_params(
            ErrorCode::ValidationFailed,
            relvo_proto::SIGNED_TUNNEL_UDP_UNAVAILABLE,
            [
                ("field".to_owned(), "protocol".to_owned()),
                (
                    "reason_code".to_owned(),
                    "signed_tunnel_udp_unavailable".to_owned(),
                ),
            ],
        ));
    }

    super::hops::require_assignable(&input.hops)?;
    if signed_udp && (workspace.id.is_nil() || workspace.status != "active") {
        return Err(validation(
            "workspace_id",
            "signed UDP requires an active workspace",
        ));
    }
    let (group, candidates) = resolve_ingress(conn, input).await?;
    super::reverse::bind(input, &candidates)?;
    let ingress_group_id = group.id;

    let egress_group_ids = super::hops::hop_egress_groups(conn, input, capabilities).await?;

    check_external_ref(conn, input, exclude_id).await?;

    // Ports: explicit agreement or pool allocation.
    let scope =
        IngressScope::from_candidates(ingress_group_id, input.pinned_ingress_node_id, &candidates);
    // A PostgreSQL writer can have committed a new route or group membership
    // while we waited for the ingress node locks. SQLite uses BEGIN IMMEDIATE.
    let refreshed;
    let existing = if let Some(batch) = batch {
        batch.refresh(conn).await?
    } else if conn.get_database_backend() == DbBackend::Postgres {
        refreshed = load_existing(conn).await?;
        &refreshed[..]
    } else {
        existing
    };
    let (start, end) = resolve_for_nodes(input, existing, exclude_id, &candidates, &scope)?;
    input.listen_port_start = start;
    input.listen_port_end = end;
    check_runtime_shape(input)?;
    let new_expanded = expanded_ports(start, end);

    // Loop check seeded per ingress candidate (pinned node, else
    // every ingress-group member) with DB-resolved endpoints.
    // Return sockets deliberately dial the ingress itself. bind() has
    // checked distinct enrolled node IDs and the sole allowed endpoint.
    let edges = if input.direction == crate::dto::enums::TunnelDirection::Reverse {
        Vec::new()
    } else {
        hop_edges(input)
    };
    if existing.iter().filter_map(|r| r.dedicated_node).any(|id| {
        candidates.iter().any(|node| node.id == id)
            || input.hops.iter().any(|hop| hop.node_id == id)
    }) {
        return Err(conflict("choose a node without an active peer agreement"));
    }
    if assigned || signed_udp {
        streams::check_ingresses(input, &candidates)?;
    }
    check_loops(&candidates, input.pinned_ingress_node_id.is_some(), &edges)?;
    direct::check_listener(input, &group, &candidates)?;

    // Quota caps against the earliest-expiry active grant's policy.
    if let Some(caps) = QuotaService::resolve_policy(conn, input.workspace_id).await? {
        caps.check_route(
            ingress_group_id,
            &egress_group_ids,
            input.protocol,
            !input.hops.is_empty(),
        )?;
        let (count, ports_sum) = workspace_usage(existing, input.workspace_id, exclude_id);
        let resulting_ports = ports_sum + new_expanded;
        let (current, is_create) = match exclude_id {
            None => (count, true),
            Some(_) => (count + 1, false),
        };
        caps.check_counts(current, resulting_ports, is_create)?;
    }

    // Check all lifecycle states on the actual ingress nodes.
    for listeners in [existing, &reservation::retained(existing)] {
        check_route(listeners, exclude_id, &scope, input)?;
    }

    Ok(Prepared {
        scope,
        egress_group_ids,
        new_expanded,
    })
}
