//! Complete paths are reconstructed only from matching directed projections.
//! Callers supply a rule ID. No route, host or port supplied by a client
//! authorizes a socket, relay, or extra hop.
use super::Hub;
use relvo_proto::{
    stage::Stage,
    v1::{HopSpec, RouteLifecycleState, TunnelDirection, TunnelRole},
};
use uuid::Uuid;

pub(crate) struct Path {
    pub nodes: Vec<Uuid>,
    pub hops: Vec<HopSpec>,
    pub host: String,
    pub port: u32,
    hashes: Vec<[u8; 32]>,
}

impl Path {
    pub fn current(&self, hub: &Hub) -> bool {
        self.nodes.iter().zip(&self.hashes).all(|(id, hash)| {
            hub.is_connected(*id)
                && hub
                    .sent
                    .get(id)
                    .is_some_and(|sent| sent.expected_hash == *hash)
        })
    }
}

impl Hub {
    pub fn install_diagnostic_members(
        &self,
        members: std::sync::Arc<dyn relvo_proto::diag::Members>,
    ) -> Result<(), &'static str> {
        self.diagnostic_members
            .set(members)
            .map_err(|_| "diagnostic members already installed")
    }

    pub(crate) fn diagnostic_choices(
        &self,
        source: Uuid,
        rule: &relvo_proto::v1::RuleSpec,
        index: usize,
    ) -> Vec<HopSpec> {
        relvo_proto::diag::adjacent(
            self.diagnostic_members.get().map(AsRef::as_ref),
            source,
            rule,
            index,
        )
        .unwrap_or_default()
    }

    fn selected_member(
        &self,
        source: Uuid,
        rule: &relvo_proto::v1::RuleSpec,
        stage: Stage,
    ) -> Option<HopSpec> {
        let index = rule.hops.len().checked_sub(1)?;
        let members = self.diagnostic_choices(source, rule, index);
        members.into_iter().find(|hop| {
            let Some(target) = hop.node_id.parse().ok().filter(|id| self.is_connected(*id)) else {
                return false;
            };
            let Some(sent) = self.sent.get(&target) else {
                return false;
            };
            sent.snapshot.rules.iter().any(|peer| {
                if peer.rule_id != rule.rule_id
                    || peer.targets != rule.targets
                    || peer.protocol != rule.protocol
                    || peer.lifecycle_state != i32::from(RouteLifecycleState::Active)
                    || !peer
                        .hops
                        .first()
                        .is_some_and(|inbound| relvo_proto::diag::same_member(hop, inbound))
                    || !peer
                        .tunnel_assignment
                        .as_ref()
                        .is_some_and(|a| a.predecessor_node_ids.contains(&source.to_string()))
                {
                    return false;
                }
                let Ok(position) = relvo_proto::validate_tunnel_assignment(peer, &hop.node_id)
                else {
                    return false;
                };
                Stage::for_recipient(peer, position)
                    .ok()
                    .flatten()
                    .is_some_and(|next| {
                        next.plan == stage.plan
                            && next.remaining.checked_add(1) == Some(stage.remaining)
                    })
            })
        })
    }

    pub(crate) fn diagnostic_path(&self, source: Uuid, rule_id: &str) -> Option<Path> {
        let mut path = Path {
            nodes: Vec::new(),
            hops: Vec::new(),
            host: String::new(),
            port: 0,
            hashes: Vec::new(),
        };
        let mut cursor = source;
        let mut previous: Option<Stage> = None;
        while path.nodes.len() <= usize::from(self.snapshots.path_limit()) {
            if cursor.is_nil() || path.nodes.contains(&cursor) || !self.is_connected(cursor) {
                return None;
            }
            let sent = self.sent.get(&cursor)?;
            let spec = sent
                .snapshot
                .rules
                .iter()
                .find(|r| r.rule_id == rule_id)?
                .clone();
            let hash = sent.expected_hash;
            drop(sent);
            let spec = &spec;
            let assigned = spec.tunnel_assignment.as_ref()?;
            let kind = relvo_proto::validate_tunnel_assignment(spec, &cursor.to_string()).ok()?;
            let stage = Stage::for_recipient(spec, kind).ok()??;
            let [target] = spec.targets.as_slice() else {
                return None;
            };
            if spec.lifecycle_state != i32::from(RouteLifecycleState::Active)
                || spec.tunnel_direction != i32::from(TunnelDirection::Forward)
                || spec
                    .pro_extensions
                    .contains_key(relvo_proto::SIGNED_GRANT_CAPABILITY)
                || spec
                    .pro_extensions
                    .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
            {
                return None;
            }
            if let Some(before) = previous {
                let from = path.nodes.last()?;
                let hop = path.hops.last()?;
                if kind == TunnelRole::Ingress
                    || stage.plan != before.plan
                    || stage.remaining.checked_add(1) != Some(before.remaining)
                    || target.host != path.host
                    || target.port != path.port
                    || !assigned.predecessor_node_ids.contains(&from.to_string())
                    || !relvo_proto::diag::same_member(spec.hops.first()?, hop)
                {
                    return None;
                }
            } else {
                if kind != TunnelRole::Ingress {
                    return None;
                }
                path.host.clone_from(&target.host);
                path.port = target.port;
            }
            path.nodes.push(cursor);
            path.hashes.push(hash);
            if kind == TunnelRole::Egress {
                return Some(path);
            }
            let next = self.selected_member(cursor, spec, stage)?;
            cursor = next.node_id.parse().ok()?;
            path.hops.push(next);
            previous = Some(stage);
        }
        None
    }
}
