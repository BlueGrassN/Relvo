//! Route save-time validation: existence/role checks,
//! matcher + scalar validation, SSRF literal check, loop check
//! seeded with the ingress endpoint resolved from the DB, quota caps,
//! and aggregated port-conflict checks — all inside the caller's txn.

use sea_orm::{ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use super::endpoint::{ingress_endpoint_of, node_groups};
use super::model::{RouteInput, expanded_ports};
use super::ports::{
    ExistingRoute, IngressScope, candidate_nodes, check_route, lookup::Lookup, reservation,
    resolve_interval, workspace_usage,
};
use super::scalars::{validate_hops_shape, validate_scalars, validate_targets};
use super::{Capabilities, direct, extension::PathStage, load_existing, streams};
use crate::dto::enums::{NodeGroupRole, NodeOrigin, Protocol};
use crate::entity::{node, node_group, node_group_member, route, workspace};
use crate::error::{ApiError, ErrorCode};
use crate::services::loop_check::{HopEdge, LoopError, check_bounded_path};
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
    limit: u8,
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
        return check_bounded_path(
            Some(model.id),
            Some(endpoint.as_str()),
            edges,
            limit,
            usize::from(limit),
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
        check_bounded_path(
            Some(model.id),
            endpoint.as_deref(),
            edges,
            limit,
            usize::from(limit),
        )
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

    // For a direct route this group is also the outbound placement.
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

pub async fn admission_workspace<C: ConnectionTrait>(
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
    prepare_listener(
        conn,
        input,
        Source::Snapshot(existing),
        exclude_id,
        capabilities,
    )
    .await
}

async fn normalize_route<C: ConnectionTrait>(
    conn: &C,
    input: &mut RouteInput,
    capabilities: &Capabilities,
) -> Result<(bool, Vec<PathStage>), ApiError> {
    if input.hops.iter().any(|hop| hop.origin == NodeOrigin::Peer) {
        return Err(validation("hops", "peer routes require a separate binding"));
    }
    validate_scalars(input)?;
    if input.targets.len() > 1 {
        let validate = capabilities
            .streams
            .targets
            .filter(|_| capabilities.selector.is_some())
            .ok_or_else(|| {
                validation("targets", "multiple targets require a registered selector")
            })?;
        validate(input)?;
        direct::normalize(input)?;
    } else {
        validate_targets(input)?;
    }
    let policy = capabilities.streams.policy_for(input);
    if policy.is_none() && input.hops.iter().any(|h| h.selection.is_some()) {
        return Err(validation("hops.selection", "unregistered path provider"));
    }
    let mut stages = Vec::new();
    input.shared_egress_group = if let Some(policy) = policy {
        if capabilities.selector.is_none() {
            return Err(validation("hops", "missing path selector"));
        }
        super::extension::lock_groups(
            conn,
            input.hops.iter().filter_map(crate::dto::HopDto::group_id),
        )
        .await?;
        let plan = policy.authorize(conn, input).await?;
        stages = plan.stages;
        plan.shared_egress_group
    } else {
        None
    };
    let assigned = streams::normalize(input, capabilities.streams)?;
    validate_hops_shape(input)?;
    Ok((assigned || policy.is_some(), stages))
}

fn check_path(
    input: &RouteInput,
    candidates: &[node::Model],
    path_limit: u8,
) -> Result<(), ApiError> {
    // Loop check seeded per ingress candidate (pinned node, else
    // every ingress-group member) with DB-resolved endpoints.
    // Return sockets deliberately dial the ingress itself. bind() has
    // checked distinct enrolled node IDs and the sole allowed endpoint.
    let edges = if input.direction == crate::dto::enums::TunnelDirection::Reverse {
        Vec::new()
    } else {
        hop_edges(input)
    };
    let pinned = input.pinned_ingress_node_id.is_some();
    if input.shared_egress_group.is_some() {
        // Alternative destinations are not consecutive forwarding stages.
        for edge in &edges {
            check_loops(candidates, pinned, std::slice::from_ref(edge), path_limit)?;
        }
    } else {
        check_loops(candidates, pinned, &edges, path_limit)?;
    }
    Ok(())
}

/// A selected member can only vary the current edge. Validate each
/// substitute against all fixed and preferred edges. The provider also
/// enforces disjoint candidate identities and endpoints across all edges.
fn check_additional_members(
    input: &RouteInput,
    ingress: &[node::Model],
    limit: u8,
    stages: &[PathStage],
) -> Result<(), ApiError> {
    if stages.is_empty() {
        return Ok(());
    }
    let mut path = hop_edges(input);
    if stages.len() != path.len() {
        return Err(validation("hops", "invalid provider edge count"));
    }
    for (index, stage) in stages.iter().enumerate() {
        let preferred = path[index].clone();
        for member in stage.members.iter().skip(1) {
            path[index] = HopEdge {
                node_id: member.node_id,
                scheme: member.scheme.clone(),
                endpoint: member.endpoint.clone(),
                via_endpoint: (!member.via_endpoint.is_empty())
                    .then(|| member.via_endpoint.clone()),
            };
            check_loops(
                ingress,
                input.pinned_ingress_node_id.is_some(),
                &path,
                limit,
            )?;
        }
        path[index] = preferred;
    }
    Ok(())
}

fn unsigned_udp_error() -> ApiError {
    with_params(
        ErrorCode::ValidationFailed,
        relvo_proto::SIGNED_TUNNEL_UDP_UNAVAILABLE,
        [
            ("field".to_owned(), "protocol".to_owned()),
            (
                "reason_code".to_owned(),
                "signed_tunnel_udp_unavailable".to_owned(),
            ),
        ],
    )
}

pub(super) enum Source<'a> {
    Current,
    Batch(&'a mut super::batch::listeners::Listeners),
    Snapshot(&'a [ExistingRoute]),
}

pub(super) async fn prepare_listener<C: ConnectionTrait>(
    conn: &C,
    input: &mut RouteInput,
    source: Source<'_>,
    exclude_id: Option<Uuid>,
    capabilities: &Capabilities,
) -> Result<Prepared, ApiError> {
    let (assigned, stages) = normalize_route(conn, input, capabilities).await?;

    // Dedupe trusted proxies preserving order.
    let mut seen = std::collections::HashSet::new();
    input.trusted_proxies.retain(|v| seen.insert(v.clone()));

    let workspace = admission_workspace(conn, input.workspace_id).await?;
    let path_limit = capabilities.streams.path_limit();
    if input.hops.len() > usize::from(path_limit) && input.shared_egress_group.is_none() {
        return Err(map_loop_error(LoopError::TooManyHops(input.hops.len())));
    }
    let signed_udp = streams::udp_eligible(input, path_limit, capabilities.streams);
    if !input.hops.is_empty() && input.protocol != Protocol::Tcp && !signed_udp {
        return Err(unsigned_udp_error());
    }

    super::hops::require_assignable(&input.hops)?;
    let planned = streams::planned(input, capabilities.streams);
    if (planned || signed_udp) && (workspace.id.is_nil() || workspace.status != "active") {
        return Err(validation(
            "workspace_id",
            "signed paths require an active workspace",
        ));
    }
    let (group, candidates) = resolve_ingress(conn, input).await?;
    super::reverse::bind(input, &candidates, capabilities.streams)?;
    let ingress_group_id = group.id;

    let egress_group_ids = super::hops::hop_egress_groups(conn, input, capabilities).await?;

    check_external_ref(conn, input, exclude_id).await?;

    // Ports: explicit agreement or pool allocation.
    let scope =
        IngressScope::from_candidates(ingress_group_id, input.pinned_ingress_node_id, &candidates);
    // A PostgreSQL writer can have committed a new route or group membership
    // while we waited for the ingress node locks. SQLite uses BEGIN IMMEDIATE.
    let refreshed;
    let lookup;
    let (existing, compact) = match source {
        Source::Batch(batch) => (batch.refresh(conn).await?, None),
        Source::Current => {
            lookup = Lookup::current(conn, input, exclude_id).await?;
            (lookup.rows.as_slice(), Some(&lookup))
        }
        Source::Snapshot(_) if conn.get_database_backend() == DbBackend::Postgres => {
            refreshed = load_existing(conn).await?;
            (refreshed.as_slice(), None)
        }
        Source::Snapshot(existing) => (existing, None),
    };
    let filtered;
    let existing = if let Some(id) = capabilities.reservation {
        filtered = super::reserved::consume(id, input, existing)?;
        filtered.as_slice()
    } else {
        existing
    };
    let (start, end) = resolve_interval(input, existing, exclude_id, &candidates, &scope)?;
    input.listen_port_start = start;
    input.listen_port_end = end;
    if let Err(error) = super::ports::check_expansion((start, end)) {
        let Some(flow) = capabilities.flow.as_ref() else {
            return Err(error);
        };
        if !flow.accepts_listener(input).await {
            return Err(error);
        }
    } else {
        check_runtime_shape(input)?;
    }
    let new_expanded = expanded_ports(start, end);

    if existing.iter().filter_map(|r| r.dedicated_node).any(|id| {
        candidates.iter().any(|node| node.id == id)
            || input.hops.iter().any(|hop| hop.node_id == id)
            || stages
                .iter()
                .any(|stage| stage.members.iter().any(|h| h.node_id == id))
    }) {
        return Err(conflict("choose a node without an active peer agreement"));
    }
    if assigned || signed_udp || planned {
        streams::check_ingresses(input, &candidates)?;
    }
    check_path(input, &candidates, path_limit)?;
    check_additional_members(input, &candidates, path_limit, &stages)?;
    direct::check_listener(input, &group, &candidates)?;

    check_capacity(
        conn,
        input,
        existing,
        compact,
        exclude_id,
        ingress_group_id,
        &egress_group_ids,
    )
    .await?;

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

/// Include the proven disjoint listeners when applying the earliest-expiry
/// active grant to the workspace. Anonymous holds never contribute.
async fn check_capacity<C: ConnectionTrait>(
    conn: &C,
    input: &RouteInput,
    existing: &[ExistingRoute],
    compact: Option<&Lookup>,
    exclude_id: Option<Uuid>,
    ingress_group_id: Uuid,
    egress_group_ids: &[Uuid],
) -> Result<(), ApiError> {
    if let Some(caps) = QuotaService::resolve_policy(conn, input.workspace_id).await? {
        caps.check_route(
            ingress_group_id,
            egress_group_ids,
            input.protocol,
            !input.hops.is_empty(),
        )?;
        let (count, ports_sum) = workspace_usage(existing, input.workspace_id, exclude_id);
        let additional = match compact {
            Some(view) => view.additional(conn, input.workspace_id).await?,
            None => 0,
        };
        let (reserved_rules, reserved_ports) =
            super::ports::holds::workspace_usage(conn, input.workspace_id).await?;
        let count = count + additional + reserved_rules;
        let resulting_ports = ports_sum
            + additional
            + reserved_ports
            + expanded_ports(input.listen_port_start, input.listen_port_end);
        let (current, is_create) = match exclude_id {
            None => (count, true),
            Some(_) => (count + 1, false),
        };
        caps.check_counts(current, resulting_ports, is_create)?;
    }

    Ok(())
}
