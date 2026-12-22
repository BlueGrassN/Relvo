//! Derive a receiving site's authority from persisted placement, never from
//! peer-supplied RV fields. Nodes/groups are fleet-global in this schema;
//! the owning workspace's validated route selects the ingress group and hops.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use relvo_proto::v1::{TunnelAssignment, TunnelRole};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use crate::dto::enums::NodeOrigin;
use crate::dto::route_parts::HopDto;
use crate::entity::{node, node_group, node_group_member, route, workspace};
use crate::error::ApiError;
use crate::services::quota::map_db;
use crate::services::route::streams;
use crate::state::AssignedStreams;

#[derive(Default)]
pub(super) struct Topology {
    groups: BTreeMap<Uuid, String>,
    private_groups: HashSet<Uuid>,
    pub(super) sources: BTreeMap<Uuid, crate::services::node_group::sources::GroupSources>,
    pub(super) members: BTreeMap<Uuid, BTreeSet<Uuid>>,
    node_roles: BTreeMap<Uuid, BTreeSet<String>>,
    eligible: BTreeMap<Uuid, serde_json::Value>,
    streams: AssignedStreams,
    workspaces: HashSet<Uuid>,
}

impl Topology {
    /// A direct diagnostic sweep needs group membership and target policy
    /// without loading all node keys and tunnel endpoints for every node.
    pub(super) async fn load_groups<C: ConnectionTrait>(db: &C) -> Result<Self, ApiError> {
        let mut members: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for (group, id) in node_group_member::Entity::find()
            .select_only()
            .column(node_group_member::Column::GroupId)
            .column(node_group_member::Column::NodeId)
            .into_tuple::<(Uuid, Uuid)>()
            .all(db)
            .await
            .map_err(map_db)?
        {
            members.entry(group).or_default().insert(id);
        }
        let mut groups = BTreeMap::new();
        let mut private_groups = HashSet::new();
        let mut sources = BTreeMap::new();
        for (id, role, allow_private, policy) in node_group::Entity::find()
            .select_only()
            .column(node_group::Column::Id)
            .column(node_group::Column::Role)
            .column(node_group::Column::AllowPrivateTargets)
            .column(node_group::Column::SourcePolicy)
            .into_tuple::<(Uuid, String, bool, Option<serde_json::Value>)>()
            .all(db)
            .await
            .map_err(map_db)?
        {
            groups.insert(id, role);
            if let Some(value) = policy {
                sources.insert(
                    id,
                    crate::services::node_group::sources::GroupSources::read(value)?,
                );
            }
            if allow_private {
                private_groups.insert(id);
            }
        }
        Ok(Self {
            groups,
            private_groups,
            sources,
            members,
            ..Self::default()
        })
    }

    pub(super) async fn load<C: ConnectionTrait>(
        db: &C,
        streams: AssignedStreams,
    ) -> Result<Self, ApiError> {
        let topology = Self::load_groups(db).await?;
        let mut node_roles: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
        for (group, ids) in &topology.members {
            if let Some(role) = topology.groups.get(group) {
                for id in ids {
                    node_roles.entry(*id).or_default().insert(role.clone());
                }
            }
        }
        // Offline means "not currently connected", not "administratively
        // disabled": newly enrolled and resumed nodes default to offline.
        let eligible = node::Entity::find()
            .select_only()
            .column(node::Column::Id)
            .column(node::Column::Ed25519Pubkey)
            .column(node::Column::TunnelEndpoint)
            .filter(node::Column::Origin.eq("local"))
            .filter(node::Column::PeerGrantId.is_null())
            .filter(node::Column::Status.is_in(["online", "offline"]))
            .into_tuple::<(Uuid, String, serde_json::Value)>()
            .all(db)
            .await
            .map_err(map_db)?
            .into_iter()
            .filter(|(id, key, _)| {
                !id.is_nil() && relvo_crypto::ed25519::public_key_from_hex(key).is_ok()
            })
            .map(|(id, _, endpoint)| (id, endpoint))
            .collect();
        let workspaces = workspace::Entity::find()
            .select_only()
            .column(workspace::Column::Id)
            .filter(workspace::Column::Status.eq("active"))
            .into_tuple::<Uuid>()
            .all(db)
            .await
            .map_err(map_db)?
            .into_iter()
            .collect();
        Ok(Self {
            node_roles,
            eligible,
            streams,
            workspaces,
            ..topology
        })
    }

    pub(super) fn allows_direct_pool(&self, group: Uuid, node: Uuid, private: bool) -> bool {
        self.members
            .get(&group)
            .is_some_and(|ids| ids.contains(&node))
            && matches!(
                self.groups.get(&group).map(String::as_str),
                Some("ingress" | "hybrid")
            )
            && (!private || self.private_groups.contains(&group))
    }

    pub(super) fn egress_groups(&self, node_id: Uuid) -> Vec<Uuid> {
        self.members
            .iter()
            .filter_map(|(group, ids)| {
                (ids.contains(&node_id)
                    && matches!(
                        self.groups.get(group).map(String::as_str),
                        Some("egress" | "hybrid")
                    ))
                .then_some(*group)
            })
            .collect()
    }

    fn assigned_hop(&self, model: &route::Model, hops: &[HopDto], hop: &HopDto) -> bool {
        let listener = self
            .eligible
            .get(&hop.node_id)
            .and_then(|endpoint| self.streams.listener(endpoint, &hop.scheme));
        hops.len() == 1
            && (model.protocol == "tcp"
                || (model.protocol == "udp" && self.streams.supports_udp(&hop.scheme)))
            && model.matcher_type == "port"
            && model
                .target_pool_json
                .as_array()
                .is_some_and(|targets| targets.len() == 1)
            && if model.direction == "reverse" {
                // The caller separately revalidates the exact registered
                // listener and certificate of the pinned ingress.
                self.streams.supports_reverse(&hop.scheme)
            } else {
                streams::valid_hop(hop, listener.as_deref())
            }
    }

    // External identities never participate in local member discovery.
    // Both projections use the locally authorized group. Only the grant
    // source can vouch for the remote predecessor and binding commitment.
    fn peer_assignment(
        &self,
        model: &route::Model,
        hops: &[HopDto],
        recipient: Uuid,
        binding: &super::seams::ExternalBinding,
    ) -> Result<TunnelAssignment, &'static str> {
        let [hop, tail @ ..] = hops else {
            return Err("missing external hop");
        };
        let entry = binding.ingress;
        let ingress = entry == recipient;
        let owner = if ingress { entry } else { hop.node_id };
        let expected = if ingress {
            "ingress"
        } else if binding.continuation {
            "relay"
        } else {
            "egress"
        };
        if binding.continuation && self.streams.path_limit() < 2 {
            return Err("path exceeds hop limit");
        }
        let role = match (ingress, binding.continuation, tail) {
            (true, _, []) => TunnelRole::Ingress,
            (false, false, []) if recipient == owner => TunnelRole::Egress,
            (false, true, [next])
                if next.hop_index == 1
                    && next.node_id != entry
                    && next.node_id != owner
                    && next.origin == NodeOrigin::Local
                    && next.grant_id.is_none()
                    && next.proof.is_none()
                    && next.tunnel_credential.is_none()
                    && streams::native_scheme(next)
                    && self.eligible.contains_key(&next.node_id)
                    && self.node_roles.get(&next.node_id).is_some_and(|roles| {
                        roles.contains("egress") || roles.contains("hybrid")
                    }) =>
            {
                if recipient == owner {
                    TunnelRole::Relay
                } else if recipient == next.node_id {
                    TunnelRole::Egress
                } else {
                    return Err("unassigned external route recipient");
                }
            }
            _ => return Err("invalid external route continuation"),
        };
        if entry.is_nil()
            || entry == hop.node_id
            || model
                .guard_policy_json
                .external_reservation
                .as_ref()
                .is_none_or(|r| r.reporter != owner || r.released)
            || model.protocol != "tcp"
            || model.matcher_type != "port"
            || !self.eligible.contains_key(&owner)
            || !self
                .members
                .get(&model.ingress_group_id)
                .is_some_and(|s| s.contains(&owner))
            || !self
                .groups
                .get(&model.ingress_group_id)
                .is_some_and(|r| r == expected || r == "hybrid")
            || model.pinned_ingress_node_id != ingress.then_some(recipient)
            || hop.grant_id.is_none()
            || !valid_presentation(hop, true)
            || model.egress_bind_ip_override.is_some()
        {
            return Err("ineligible local peer placement");
        }
        Ok(TunnelAssignment {
            recipient_node_id: recipient.to_string(),
            role: role.into(),
            hop_index: (!ingress).then_some(0),
            predecessor_node_ids: if ingress {
                Vec::new()
            } else {
                vec![if recipient == owner { entry } else { owner }.to_string()]
            },
        })
    }

    pub(super) fn ingress_nodes(
        &self,
        model: &route::Model,
    ) -> Result<BTreeSet<Uuid>, &'static str> {
        if !matches!(
            self.groups.get(&model.ingress_group_id).map(String::as_str),
            Some("ingress" | "hybrid")
        ) {
            return Err("no eligible ingress group");
        }
        let group = self
            .members
            .get(&model.ingress_group_id)
            .ok_or("empty ingress group")?;
        let mut ingress = BTreeSet::new();
        if let Some(id) = model.pinned_ingress_node_id {
            if !group.contains(&id) || !self.eligible.contains_key(&id) {
                return Err("pinned ingress no longer eligible");
            }
            ingress.insert(id);
        } else {
            for id in group {
                if self.eligible.contains_key(id) {
                    ingress.insert(*id);
                    if ingress.len() > relvo_proto::MAX_TUNNEL_PREDECESSORS {
                        return Err("too many allowed ingress nodes");
                    }
                }
            }
        }
        if ingress.is_empty() {
            return Err("no eligible ingress");
        }
        Ok(ingress)
    }

    /// An error withholds this route (including its egress policy) from the
    /// signed output. Rejecting the *entire snapshot* would retain old rights.
    pub(super) fn assignment(
        &self,
        model: &route::Model,
        hops: &[HopDto],
        recipient: Uuid,
        grants_enabled: bool,
        external: Option<&super::seams::ExternalBinding>,
    ) -> Result<TunnelAssignment, &'static str> {
        if model.id.is_nil()
            || model.workspace_id.is_nil()
            || !self.workspaces.contains(&model.workspace_id)
            || model.lifecycle_state != crate::dto::enums::RouteLifecycleState::Active
            || !matches!(model.direction.as_str(), "forward" | "reverse")
            || !(1..=usize::from(self.streams.path_limit())).contains(&hops.len())
        {
            return Err("invalid or unsupported route");
        }
        relvo_proto::validate_signed_tunnel_protocol(super::snapshot_map::protocol(
            crate::services::quota::model::parse_enum(&model.protocol, "protocol", model.id)
                .map_err(|_| "invalid stored protocol")?,
        ))?;
        if model.direction == "reverse"
            && (model.matcher_type != "port"
                || !model.pinned_ingress_node_id.is_some_and(|entry| {
                    self.eligible.get(&entry).is_some_and(|value| {
                        crate::services::route::reverse::matches(entry, value, hops, self.streams)
                    })
                }))
        {
            return Err("invalid return route or changed ingress listener");
        }
        if let Some(hop) = hops.first()
            && grants_enabled
            && hop.origin == NodeOrigin::Peer
        {
            let binding = external.ok_or("missing external route binding")?;
            return self.peer_assignment(model, hops, recipient, binding);
        }
        if model.protocol == "udp"
            && (model.matcher_type != "port"
                || hops.iter().any(|hop| {
                    !streams::valid_udp_hop(hop) && !self.assigned_hop(model, hops, hop)
                }))
        {
            return Err(relvo_proto::SIGNED_TUNNEL_UDP_UNAVAILABLE);
        }
        let ingress = self.ingress_nodes(model)?;
        let mut seen = ingress.clone();
        for (index, hop) in hops.iter().enumerate() {
            if u32::try_from(index) != Ok(hop.hop_index)
                || !seen.insert(hop.node_id)
                || !self.eligible.contains_key(&hop.node_id)
                || hop.origin != NodeOrigin::Local
                || !valid_presentation(hop, grants_enabled && hops.len() == 1)
                || !(streams::native_scheme(hop) || self.assigned_hop(model, hops, hop))
                || hop.tunnel_credential.as_ref().is_some_and(|s| {
                    let text = s.expose().as_bytes();
                    text.is_empty()
                        || !text.len().is_multiple_of(2)
                        || !text.iter().all(u8::is_ascii_hexdigit)
                })
            {
                return Err("ineligible, repeated or unsupported hop");
            }
            let final_hop = index + 1 == hops.len();
            if !self.node_roles.get(&hop.node_id).is_some_and(|roles| {
                roles.contains("egress")
                    || roles.contains("hybrid")
                    || (!final_hop && roles.contains("relay"))
            }) {
                return Err("hop no longer in an eligible group");
            }
        }
        if ingress.contains(&recipient) {
            return Ok(TunnelAssignment {
                recipient_node_id: recipient.to_string(),
                role: TunnelRole::Ingress.into(),
                hop_index: None,
                predecessor_node_ids: Vec::new(),
            });
        }
        let index = hops
            .iter()
            .position(|h| h.node_id == recipient)
            .ok_or("no local role")?;
        let predecessors = if index == 0 {
            ingress.iter().map(ToString::to_string).collect()
        } else {
            vec![hops[index - 1].node_id.to_string()]
        };
        let role = if index + 1 == hops.len() {
            TunnelRole::Egress
        } else {
            TunnelRole::Relay
        };
        Ok(TunnelAssignment {
            recipient_node_id: recipient.to_string(),
            role: role.into(),
            hop_index: Some(hops[index].hop_index),
            predecessor_node_ids: predecessors,
        })
    }
}

// The first hop of a one-hop path may present a grant in place of
// a tunnel credential. The decoded proof is checked before materialization.
fn valid_presentation(hop: &HopDto, may_grant: bool) -> bool {
    match (hop.grant_id, &hop.proof) {
        (None, None) => true,
        (Some(id), Some(_)) => may_grant && !id.is_nil() && hop.tunnel_credential.is_none(),
        _ => false,
    }
}

impl Topology {
    /// A registered provider cannot introduce a second role, an unregistered
    /// member or a peer into a local receiver list. Predecessors are derived
    /// from the previous edge only and signed separately for each recipient.
    pub(super) fn staged_assignment(
        &self,
        model: &route::Model,
        hops: &[HopDto],
        recipient: Uuid,
        stages: &[crate::services::route::extension::PathStage],
        reserved: &HashSet<Uuid>,
    ) -> Result<TunnelAssignment, &'static str> {
        if stages.len() != hops.len() || model.direction != "forward" {
            return Err("invalid edge count or direction");
        }
        let mut seen = self.ingress_nodes(model)?;
        let mut local = None;
        for (i, (stage, preferred)) in stages.iter().zip(hops).enumerate() {
            if stage
                .members
                .first()
                .is_none_or(|h| h.node_id != preferred.node_id)
                || stage.members.len() > relvo_proto::MAX_TUNNEL_PREDECESSORS
                || !relvo_proto::stage::is_policy(stage.name)
            {
                return Err("invalid path edge");
            }
            let group = preferred.group_id();
            if let Some(id) = group {
                let role = self.groups.get(&id).ok_or("missing hop group")?;
                if !(matches!(role.as_str(), "egress" | "hybrid")
                    || (i + 1 < hops.len() && role == "relay"))
                {
                    return Err("invalid hop group role");
                }
            }
            for member in &stage.members {
                let node = member.node_id;
                if !seen.insert(node)
                    || reserved.contains(&node)
                    || !self.eligible.contains_key(&node)
                    || !streams::valid_udp_hop(member)
                    || member.hop_index != preferred.hop_index
                    || member.scheme != preferred.scheme
                    || !preferred.includes(node, |g| {
                        self.members.get(&g).is_some_and(|s| s.contains(&node))
                    })
                {
                    return Err("unavailable or duplicate path member");
                }
                if node == recipient {
                    local = Some(i);
                }
            }
        }
        let primary = local.map_or(recipient, |i| hops[i].node_id);
        let mut role = self.assignment(model, hops, primary, false, None)?;
        role.recipient_node_id = recipient.to_string();
        if let Some(i) = local.and_then(|n| n.checked_sub(1)) {
            role.predecessor_node_ids = stages[i]
                .members
                .iter()
                .map(|h| h.node_id.to_string())
                .collect();
            role.predecessor_node_ids.sort_unstable();
        }
        Ok(role)
    }
}
