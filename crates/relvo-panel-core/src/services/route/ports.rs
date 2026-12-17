//! Port allocation semantics: conflict key
//! `(ingress node, listen_ip, port, proto)`, per-rule expansion
//! `<= 256`, ingress-group pool **intersection**, reserved-port
//! blacklist, and ephemeral-range avoidance for auto-allocation.
//!
//! Documented choices: an unspecified listen IP is the wildcard
//! `0.0.0.0` and overlaps every specific IP; suspended / expired
//! routes keep holding their ports (only hard delete frees them);
//! explicit ports may sit in the ephemeral range, auto-allocation
//! never does; an empty node `port_pool_spec` means unrestricted.

pub(super) mod reservation;
mod scope;
pub(crate) use scope::check_membership;
pub use scope::{IngressScope, ingress_scope};

use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use uuid::Uuid;

use super::intervals::{
    Intervals, contains_range, intersect, normalize, parse_port_spec, subtract,
};
use super::model::{RouteInput, expanded_ports, parse_port_range, route_ports};
use crate::dto::enums::{MatcherType, Protocol, ProxyProtoMode, TunnelDirection};
use crate::entity::{node, node_group, node_group_member, route};
use crate::error::{ApiError, ErrorCode};
use crate::services::quota::{map_db, validation, with_params};

pub const MAX_EXPANDED_PORTS: i64 = 256;
pub const EPHEMERAL_RANGE: (u32, u32) = (32_768, 60_999);
pub const WILDCARD_IP: &str = "0.0.0.0";

#[derive(Debug, Clone)]
pub struct ExistingRoute {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub dedicated_node: Option<Uuid>,
    pub scope: IngressScope,
    pub start: u32,
    pub end: u32,
    pub protocol: Protocol,
    pub listen_ip: String,
    pub(super) shared_sni: Option<String>,
}

impl ExistingRoute {
    // Identical binds only. A wildcard and a specific address would require
    // separate kernel sockets. An allow list never opts a port rule into sharing.
    fn shares(&self, ip: &str, sni: Option<(Uuid, &str)>) -> bool {
        sni.is_some_and(|(workspace, host)| {
            !workspace.is_nil()
                && self.workspace_id == workspace
                && self.listen_ip == ip
                && self
                    .shared_sni
                    .as_ref()
                    .is_some_and(|name| !name.eq_ignore_ascii_case(host))
        })
    }
}

fn persisted_sni(m: &route::Model) -> Option<String> {
    if m.matcher_type != "tls_sni"
        || m.protocol != "tcp"
        || m.direction != "forward"
        || m.inbound_proxy_protocol != "off"
        || !m.hops_json.as_array().is_some_and(Vec::is_empty)
        || m.target_pool_json.as_array().is_none_or(|v| v.len() != 1)
    {
        return None;
    }
    // A malformed legacy matcher must still reserve the entire listener.
    relvo_core::peek::SniPolicy::compile(Some(&m.matcher_value), &[], &[]).ok()??;
    Some(m.matcher_value.clone())
}

#[must_use]
pub fn effective_ip(override_ip: &Option<String>) -> String {
    match override_ip {
        Some(ip) if !ip.trim().is_empty() => ip.trim().parse::<std::net::IpAddr>().map_or_else(
            |_| ip.trim().to_ascii_lowercase(),
            |addr| addr.to_canonical().to_string(),
        ),
        _ => WILDCARD_IP.to_owned(),
    }
}

#[must_use]
pub fn ip_overlap(a: &str, b: &str) -> bool {
    a == b || is_wildcard(a) || is_wildcard(b)
}

fn is_wildcard(ip: &str) -> bool {
    matches!(ip, WILDCARD_IP | "::" | "*" | "")
}

#[must_use]
pub fn proto_overlap(a: Protocol, b: Protocol) -> bool {
    use Protocol::{Tcp, TcpUdp, Udp};
    matches!((a, b), (Tcp, Tcp) | (Udp, Udp) | (TcpUdp, _) | (_, TcpUdp))
}

pub async fn load_existing<C: ConnectionTrait>(conn: &C) -> Result<Vec<ExistingRoute>, ApiError> {
    let rows = route::Entity::find().all(conn).await.map_err(map_db)?;
    let groups = if rows.iter().any(|r| r.pinned_ingress_node_id.is_none()) {
        scope::group_nodes(conn).await?
    } else {
        std::collections::HashMap::new()
    };
    rows.iter()
        .filter(|m| !super::peer::withdrawn(m))
        .map(|m| {
            let scope = match m.pinned_ingress_node_id {
                Some(id) => IngressScope::Pinned(id),
                None => IngressScope::Group {
                    id: m.ingress_group_id,
                    nodes: groups.get(&m.ingress_group_id).cloned().unwrap_or_default(),
                },
            };
            listener(m, scope)
        })
        .collect()
}

pub(super) fn listener(m: &route::Model, scope: IngressScope) -> Result<ExistingRoute, ApiError> {
    let (start, end) = route_ports(m);
    Ok(ExistingRoute {
        dedicated_node: super::peer::dedicated_node(m)?,
        scope,
        id: m.id,
        workspace_id: m.workspace_id,
        start,
        end,
        protocol: crate::services::quota::model::parse_enum(&m.protocol, "protocol", m.id)?,
        listen_ip: effective_ip(&m.listen_ip_override),
        shared_sni: persisted_sni(m),
    })
}

/// Include temporary reservations exactly once for repeated conflict checks
/// (e.g. each line in an import preview). Do not count them against quotas.
pub async fn load_listeners<C: ConnectionTrait>(conn: &C) -> Result<Vec<ExistingRoute>, ApiError> {
    let mut listeners = load_existing(conn).await?;
    listeners.extend(reservation::retained(&listeners));
    Ok(listeners)
}

/// Check a listener snapshot, including any temporary reservations.
pub fn check_conflicts(
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
    scope: &IngressScope,
    listen_ip: &str,
    protocol: Protocol,
    start: u32,
    end: u32,
) -> Result<(), ApiError> {
    check_listener(
        existing,
        exclude_id,
        scope,
        listen_ip,
        protocol,
        (start, end),
        None,
    )
}

pub(super) fn check_route(
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
    scope: &IngressScope,
    input: &RouteInput,
) -> Result<(), ApiError> {
    let shared = input.matcher_type == MatcherType::TlsSni
        && input.protocol == Protocol::Tcp
        && input.direction == TunnelDirection::Forward
        && input.inbound_proxy_protocol == ProxyProtoMode::Off
        && input.hops.is_empty()
        && input.targets.len() == 1;
    check_listener(
        existing,
        exclude_id,
        scope,
        &effective_ip(&input.listen_ip_override),
        input.protocol,
        (input.listen_port_start, input.listen_port_end),
        shared.then(|| (input.workspace_id, input.matcher_value.trim())),
    )
}

fn check_listener(
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
    scope: &IngressScope,
    listen_ip: &str,
    protocol: Protocol,
    (start, end): (u32, u32),
    sni: Option<(Uuid, &str)>,
) -> Result<(), ApiError> {
    for other in existing {
        if Some(other.id) == exclude_id || other.start == 0 {
            continue;
        }
        if start <= other.end
            && end >= other.start
            && ip_overlap(listen_ip, &other.listen_ip)
            && proto_overlap(protocol, other.protocol)
            && scope.overlaps(&other.scope)
            && !other.shares(listen_ip, sni)
        {
            return Err(with_params(
                ErrorCode::Conflict,
                "listen port conflict",
                [
                    ("listen_ip".into(), listen_ip.to_owned()),
                    ("port".into(), start.to_string()),
                    (
                        "protocol".into(),
                        serde_json::to_string(&protocol)
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_owned(),
                    ),
                    ("conflicting_route_id".into(), other.id.to_string()),
                ],
            ));
        }
    }
    Ok(())
}

/// `(route_count, expanded_port_sum)` for a workspace, excluding one
/// route (the route being updated; `None` on create).
#[must_use]
pub fn workspace_usage(
    existing: &[ExistingRoute],
    workspace_id: Uuid,
    exclude_id: Option<Uuid>,
) -> (i64, i64) {
    let mut count = 0;
    let mut ports = 0;
    for other in existing {
        if other.workspace_id != workspace_id || Some(other.id) == exclude_id {
            continue;
        }
        count += 1;
        ports += expanded_ports(other.start, other.end);
    }
    (count, ports)
}

pub(super) async fn candidate_nodes<C: ConnectionTrait>(
    conn: &C,
    ingress_group_id: Uuid,
    pinned: Option<Uuid>,
) -> Result<Vec<node::Model>, ApiError> {
    // Serialize placement against membership changes and listener allocation.
    let pg = conn.get_database_backend() == DbBackend::Postgres;
    if pg {
        node_group::Entity::find_by_id(ingress_group_id)
            .lock_shared()
            .one(conn)
            .await
            .map_err(map_db)?
            .ok_or_else(|| validation("ingress_group_id", "ingress group missing"))?;
    }
    if let Some(node_id) = pinned {
        let mut query = node::Entity::find_by_id(node_id);
        if pg {
            query = query.lock_exclusive();
        }
        let model = query.one(conn).await.map_err(map_db)?;
        return Ok(model.into_iter().collect());
    }
    let members = node_group_member::Entity::find()
        .filter(node_group_member::Column::GroupId.eq(ingress_group_id))
        .all(conn)
        .await
        .map_err(map_db)?;
    if members.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = members.iter().map(|m| m.node_id).collect();
    let mut query = node::Entity::find()
        .filter(node::Column::Id.is_in(ids))
        .order_by_asc(node::Column::Id);
    if pg {
        query = query.lock_exclusive();
    }
    let nodes = query.all(conn).await.map_err(map_db)?;
    Ok(nodes)
}

/// Resolve pinned-only placement in the same order as route creation.
pub(crate) async fn preview_group<C: ConnectionTrait>(
    conn: &C,
    group: Option<Uuid>,
    pinned: Option<Uuid>,
) -> Result<Option<Uuid>, ApiError> {
    match (group, pinned) {
        (None, Some(id)) => Ok(super::endpoint::node_groups(conn, id)
            .await?
            .into_iter()
            .find(|(_, role)| matches!(role.as_str(), "ingress" | "hybrid"))
            .map(|(id, _)| id)),
        _ => Ok(group),
    }
}

/// Take a read-only snapshot. Unlike the write path, an unbound group
/// or a pin outside the specified group gives no placement information.
pub(crate) async fn preview_ports<C: ConnectionTrait>(
    conn: &C,
    group: Uuid,
    pinned: Option<Uuid>,
) -> Result<Option<(IngressScope, IngressPorts)>, ApiError> {
    let mut members = node_group_member::Entity::find()
        .inner_join(node_group::Entity)
        .filter(node_group_member::Column::GroupId.eq(group))
        .filter(node_group::Column::Role.is_in(["ingress", "hybrid"]));
    if let Some(id) = pinned {
        members = members.filter(node_group_member::Column::NodeId.eq(id));
    }
    let nodes: Vec<_> = members
        .find_also_related(node::Entity)
        .all(conn)
        .await
        .map_err(map_db)?
        .into_iter()
        .filter_map(|(_, node)| node)
        .collect();
    if nodes.is_empty() {
        return Ok(None);
    }
    let scope = IngressScope::from_candidates(group, pinned, &nodes);
    let available = IngressPorts::from_nodes(&nodes)
        .map_err(|_| ApiError::internal("invalid ingress configuration"))?;
    Ok(Some((scope, available)))
}

pub(crate) struct IngressPorts {
    pool: Intervals,
    reserved: Intervals,
}

pub(crate) enum PortRestriction {
    OutsidePool,
    Reserved,
}

impl PortRestriction {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::OutsidePool => "port outside ingress port pool",
            Self::Reserved => "port is reserved",
        }
    }
}

impl IngressPorts {
    fn from_nodes(nodes: &[node::Model]) -> Result<Self, ApiError> {
        let mut pool: Intervals = vec![(1, 65_535)];
        let mut reserved = Intervals::new();
        for node in nodes {
            if !node.port_pool_spec.trim().is_empty() {
                pool = intersect(&pool, &parse_port_spec(&node.port_pool_spec));
            }
            reserved.extend(parse_port_spec(&node.reserved_ports));
            if let Some(port) = crate::services::node::managed::port(&node.tunnel_endpoint)? {
                reserved.push((u32::from(port), u32::from(port)));
            }
        }
        Ok(Self {
            pool,
            reserved: normalize(reserved),
        })
    }

    pub(crate) fn restriction(&self, start: u32, end: u32) -> Option<PortRestriction> {
        if !contains_range(&self.pool, start, end) {
            return Some(PortRestriction::OutsidePool);
        }
        if self.reserved.iter().any(|&(s, e)| start <= e && end >= s) {
            return Some(PortRestriction::Reserved);
        }
        None
    }
}

/// Resolve listen ports for an input: explicit (matcher/DTO agreement)
/// or auto-allocated lowest free block from the pool intersection.
pub async fn resolve_ports<C: ConnectionTrait>(
    conn: &C,
    input: &RouteInput,
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
) -> Result<(u32, u32), ApiError> {
    let group = input.ingress_group_id.unwrap_or_default();
    let nodes = candidate_nodes(conn, group, input.pinned_ingress_node_id).await?;
    let scope = IngressScope::from_candidates(group, input.pinned_ingress_node_id, &nodes);
    resolve_for_nodes(input, existing, exclude_id, &nodes, &scope)
}

pub(super) fn resolve_for_nodes(
    input: &RouteInput,
    existing: &[ExistingRoute],
    exclude_id: Option<Uuid>,
    nodes: &[node::Model],
    scope: &IngressScope,
) -> Result<(u32, u32), ApiError> {
    let dto_pair = match (input.listen_port_start, input.listen_port_end) {
        (0, 0) => None,
        (s, e) if s == 0 || e == 0 => {
            return Err(validation(
                "listen_port_start",
                "incomplete listen port range",
            ));
        }
        pair => Some(pair),
    };
    let matcher_pair = match input.matcher_type {
        MatcherType::Port => {
            let text = input.matcher_value.trim();
            if text.is_empty() {
                None
            } else {
                Some(
                    parse_port_range(text)
                        .ok_or_else(|| validation("matcher_value", "invalid port or range"))?,
                )
            }
        }
        MatcherType::TlsSni => None,
    };
    let chosen = match (matcher_pair, dto_pair) {
        (Some(a), Some(b)) if a != b => {
            return Err(validation(
                "listen_port_start",
                "matcher_value and listen ports disagree",
            ));
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };

    let available = IngressPorts::from_nodes(nodes)?;
    if let Some((start, end)) = chosen {
        if start == 0 || end > 65_535 || start > end {
            return Err(validation("listen_port_start", "port out of range"));
        }
        if expanded_ports(start, end) > MAX_EXPANDED_PORTS {
            return Err(validation(
                "listen_port_start",
                "expanded ports exceed 256 per rule",
            ));
        }
        if let Some(reason) = available.restriction(start, end) {
            return Err(validation("listen_port_start", reason.message()));
        }
        return Ok((start, end));
    }

    // Auto-allocate a single port: intersection minus reserved minus
    // ephemeral minus overlapping listeners on these ingress nodes.
    let listen_ip = effective_ip(&input.listen_ip_override);
    let occupied: Intervals = normalize(
        existing
            .iter()
            .chain(&reservation::retained(existing))
            .filter(|o| {
                Some(o.id) != exclude_id
                    && o.start > 0
                    && ip_overlap(&listen_ip, &o.listen_ip)
                    && proto_overlap(input.protocol, o.protocol)
                    && scope.overlaps(&o.scope)
            })
            .map(|o| (o.start, o.end))
            .collect(),
    );
    let mut free = subtract(&available.pool, &available.reserved);
    free = subtract(&free, &vec![(1, 1023)]);
    free = subtract(&free, &vec![EPHEMERAL_RANGE]);
    free = subtract(&free, &occupied);
    match free.first() {
        Some(&(s, _)) => Ok((s, s)),
        None => Err(with_params(
            ErrorCode::Conflict,
            "port pool exhausted",
            [("requested_ports".into(), "1".into())],
        )),
    }
}
