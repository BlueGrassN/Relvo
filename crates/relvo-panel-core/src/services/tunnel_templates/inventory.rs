//! Resolve only the groups and local, enrolled nodes referenced by edited
//! paths. Revalidate at save time, independent of any browser inventory.
use std::collections::{HashMap, HashSet};

use relvo_proto::MAX_TUNNEL_PREDECESSORS;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, JoinType, QueryFilter, QuerySelect,
    RelationTrait,
};
use uuid::Uuid;

use super::shape::{self, MAX_PATHS};
use crate::dto::route_parts::HopDto;
use crate::dto::tunnel_template::{TunnelTemplate, TunnelTemplateLeg};
use crate::entity::{node, node_group, node_group_member as member};
use crate::error::ApiError;
use crate::services::loop_check::{HopEdge, check_bounded_path, normalize_endpoint};
use crate::services::node::{managed, validate::validate_tunnel_addr};
use crate::services::quota::validation;
use crate::services::route::{endpoint::ingress_endpoint_of, streams};
use crate::state::AssignedStreams;

struct Inventory {
    groups: HashMap<Uuid, Vec<Uuid>>,
    nodes: HashMap<Uuid, node::Model>,
    exits: HashSet<Uuid>,
    relays: HashSet<Uuid>,
}

impl Inventory {
    async fn load<C: ConnectionTrait>(db: &C, paths: &[&TunnelTemplate]) -> Result<Self, ApiError> {
        use member::Column as M;
        use node_group::Column as G;
        let mut node_ids = HashSet::new();
        let mut ingress = Condition::any();
        for path in paths {
            node_ids.extend(path.legs.iter().map(|l| l.node_id));
            let mut placement = Condition::all().add(M::GroupId.eq(path.group));
            if let Some(pin) = shape::pin(path)? {
                placement = placement.add(M::NodeId.eq(pin));
            }
            ingress = ingress.add(placement);
        }
        let mut exits = HashSet::new();
        let mut relays = HashSet::new();
        for ids in node_ids.iter().copied().collect::<Vec<_>>().chunks(500) {
            let roles = member::Entity::find()
                .join(JoinType::InnerJoin, member::Relation::NodeGroup.def())
                .filter(M::NodeId.is_in(ids.iter().copied()))
                .filter(G::Role.is_in(["egress", "relay", "hybrid"]))
                .select_only()
                .column(M::NodeId)
                .column(G::Role)
                .distinct()
                .into_tuple::<(Uuid, String)>()
                .all(db)
                .await?;
            for (id, role) in roles {
                if role != "relay" {
                    exits.insert(id);
                }
                relays.insert(id);
            }
        }
        let limit = MAX_PATHS * MAX_TUNNEL_PREDECESSORS;
        let members = member::Entity::find()
            .join(JoinType::InnerJoin, member::Relation::NodeGroup.def())
            .filter(ingress)
            .filter(G::Role.is_in(["ingress", "hybrid"]))
            .limit((limit + 1) as u64)
            .all(db)
            .await?;
        if members.len() > limit {
            return Err(validation("pin", "select individual ingress nodes"));
        }
        let mut groups: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for row in members {
            groups.entry(row.group_id).or_default().push(row.node_id);
            node_ids.insert(row.node_id);
        }
        let mut nodes = HashMap::new();
        for ids in node_ids.into_iter().collect::<Vec<_>>().chunks(500) {
            let rows = node::Entity::find()
                .filter(node::Column::Id.is_in(ids.iter().copied()))
                .all(db)
                .await?;
            nodes.extend(
                rows.into_iter()
                    .filter(streams::eligible)
                    .map(|n| (n.id, n)),
            );
        }
        Ok(Self {
            groups,
            nodes,
            exits,
            relays,
        })
    }

    fn check_path(&self, path: &TunnelTemplate, assigned: AssignedStreams) -> Result<(), ApiError> {
        let limit = assigned.path_limit();
        let mut edges = Vec::new();
        for (index, leg) in path.legs.iter().enumerate() {
            let eligible = if index + 1 == path.legs.len() {
                &self.exits
            } else {
                &self.relays
            };
            let next = self
                .nodes
                .get(&leg.node_id)
                .filter(|n| eligible.contains(&n.id))
                .ok_or_else(|| validation("legs", "unavailable node or incompatible group role"))?;
            if !listener(next, leg, path.legs.len(), assigned) {
                return Err(validation("legs", "transport or listener changed"));
            }
            edges.push(HopEdge {
                node_id: next.id,
                scheme: leg.transport.clone(),
                endpoint: leg.endpoint.clone(),
                via_endpoint: None,
            });
        }
        let pin = shape::pin(path)?;
        let mut count = 0;
        let mut resolved = false;
        for id in self.groups.get(&path.group).into_iter().flatten() {
            if pin.is_some_and(|p| p != *id) {
                continue;
            }
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            count += 1;
            if count > MAX_TUNNEL_PREDECESSORS {
                return Err(validation("pin", "select an individual ingress node"));
            }
            let endpoint = ingress_endpoint_of(node).filter(|s| shape::address(s));
            resolved |= endpoint.is_some();
            check_bounded_path(
                Some(*id),
                endpoint.as_deref(),
                &edges,
                limit,
                usize::from(limit),
            )
            .map_err(|_| validation("legs", "invalid tunnel path or routing loop"))?;
        }
        if !resolved {
            return Err(validation(
                "group",
                "no eligible ingress with a published endpoint",
            ));
        }
        Ok(())
    }
}

pub(super) async fn check<C: ConnectionTrait>(
    db: &C,
    paths: &[&TunnelTemplate],
    assigned: AssignedStreams,
) -> Result<(), ApiError> {
    if paths.is_empty() {
        return Ok(());
    }
    if paths
        .iter()
        .any(|p| p.legs.len() > usize::from(assigned.path_limit()))
    {
        return Err(validation("legs", "too many tunnel hops"));
    }
    let inventory = Inventory::load(db, paths).await?;
    for path in paths {
        inventory.check_path(path, assigned)?;
    }
    Ok(())
}

fn listener(
    node: &node::Model,
    leg: &TunnelTemplateLeg,
    count: usize,
    assigned: AssignedStreams,
) -> bool {
    let Some(authority) = shape::authority(&leg.transport, &leg.endpoint) else {
        return false;
    };
    let Some((host, _)) = authority.rsplit_once(':') else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Err(err) = validate_tunnel_addr(bare) {
        tracing::warn!(code = ?err.code, "template listener failed node address validation");
        return false;
    }
    let tunnel = &node.tunnel_endpoint;
    if relvo_proto::diag::native_scheme(&leg.transport).is_some() {
        if leg.transport == "cdn_wss" && leg.automatic {
            return false;
        }
        let current = ingress_endpoint_of(node).filter(|v| shape::address(v));
        if leg.automatic {
            let registered = if leg.transport == "wss" {
                crate::services::route::registered_wss_endpoint(node).ok()
            } else {
                current.clone()
            };
            if registered.as_deref() != Some(leg.endpoint.as_str()) {
                return false;
            }
        }
        if managed::requested(tunnel) {
            let Some(current) = current else {
                return false;
            };
            if normalize_endpoint(&current) == normalize_endpoint(authority)
                && leg.transport != "tls"
            {
                return false;
            }
        }
        return true;
    }
    if count != 1 || !leg.automatic {
        return false;
    }
    let listener = assigned.listener(tunnel, &leg.transport);
    let hop = HopDto {
        node_id: node.id,
        scheme: leg.transport.clone(),
        endpoint: leg.endpoint.clone(),
        server_name: relvo_crypto::ca::node_dns_name(*node.id.as_bytes()),
        ..Default::default()
    };
    streams::valid_hop(&hop, listener.as_deref())
}
