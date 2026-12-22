//! Signed production tunnel admissions. A receiving node owns exactly its
//! assigned edge, not every edge carried for forwarding by the `RuleSpec`.
//! Only operator-bound, mutually authenticated transport listeners can admit
//! data. Diagnostics, federation and unauthenticated legs are separate grants.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

mod grants;
mod ingress;
mod selection;
pub(super) type Provider = Option<Box<dyn super::GrantProvider>>;
pub(super) use ingress::Ingress;

use relvo_core::TunnelEndpoint;
use relvo_core::dns::valid_target_host;
use relvo_core::port_range::expand_rule_ports;
use relvo_core::tunnel_server::{EgressPolicy, ShouldSendPp};
use relvo_proto::v1::{
    CutoffMode, DnsPolicy, EgressRulePolicy, MatcherType, RouteLifecycleState, RuleSpec,
    TunnelDirection, TunnelRole,
};
use relvo_proto::{SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY};
use relvo_transport::frame::{FrameCmd, RvFrameHeader};
use uuid::Uuid;

use super::RuntimeConfig;
use super::compile::{Disposition, ProxyModes};
use super::policy::tunnel_endpoint_of;
use super::route::{build_hops, target_endpoint};
use crate::snapshot::Snapshot;
use relvo_transport::reverse::ReturnPeer;

#[derive(Default)]
pub(super) struct SignedRoutes {
    epoch: String,
    version: u64,
    pub(super) grants: Arc<grants::Grants>,
    pub(super) channels: HashMap<Uuid, [u8; 32]>,
    receivers: HashMap<Uuid, Receiver>,
    pub(super) return_entries: HashMap<Uuid, ReturnPeer>,
    pub(super) return_exits: HashMap<ReturnPeer, (Uuid, TunnelEndpoint)>,
    rejected: HashMap<Uuid, &'static str>,
}

struct Receiver {
    selector: Option<Arc<dyn relvo_core::TargetSelector>>,
    stage: Option<relvo_proto::stage::Stage>,
    cmd: FrameCmd,
    sends_proxy: bool,
    scheme: String,
    peers: HashSet<Uuid>,
    destination: Destination,
}

enum Destination {
    Relay {
        next_node: Uuid,
        endpoint: Box<TunnelEndpoint>,
        targets: HashSet<String>,
    },
    Egress(HashMap<String, EgressPolicy>),
}

impl SignedRoutes {
    pub(super) fn new(
        config: &RuntimeConfig,
        snapshot: &Snapshot,
        provider: &mut Provider,
    ) -> Self {
        let mut routes = Self {
            epoch: snapshot.cluster_epoch.clone(),
            version: snapshot.config_version,
            ..Self::default()
        };
        let mut grants = grants::Grants::default();
        if provider.is_none() {
            *provider = config
                .grant_factory
                .as_ref()
                .map(|make| make(&config.state_dir));
        }
        if let Some(provider) = provider {
            provider.begin();
        }
        let recipient = config.node_id.to_string();
        // The dedicated peer runtime holds a transport trusting a different
        // certificate authority. It may not execute *any* other rule, even
        // a direct one. Conversely ordinary runtimes cannot consume a peer
        // assignment via their local transport or generic grant verifier.
        let dedicated = config.known_extensions.contains(SIGNED_PEER_CAPABILITY);
        for (&id, spec) in &snapshot.rules {
            if dedicated != spec.pro_extensions.contains_key(SIGNED_PEER_CAPABILITY) {
                routes
                    .rejected
                    .insert(id, "peer assignment and runtime scope disagree");
                continue;
            }
            if spec.lifecycle_state != i32::from(RouteLifecycleState::Active)
                || spec.hops.is_empty()
                    && spec.tunnel_assignment.is_none()
                    && !spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
            {
                continue;
            }
            let mut channel = None;
            let prepared = receiver_for(
                config,
                &recipient,
                spec,
                snapshot.egress.get(&id),
                &mut channel,
            )
            .and_then(|receiver| {
                if spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY) {
                    grants.stage(config, &snapshot.cluster_epoch, id, spec, provider)?;
                }
                if spec.tunnel_direction == i32::from(TunnelDirection::Reverse) {
                    routes.register_return(config, id, spec)?;
                }
                Ok(receiver)
            });
            if prepared.is_ok()
                && let Some(key) = channel
            {
                routes.channels.insert(id, key);
            }
            match prepared {
                Ok(Some(receiver)) => {
                    routes.receivers.insert(id, receiver);
                }
                Ok(None) => {} // Explicit ingress; no receive permission.
                Err(reason) => {
                    routes.rejected.insert(id, reason);
                    tracing::warn!(rule_id = %id, reason, "tunnel assignment not installed");
                }
            }
        }
        routes.grants = Arc::new(grants);
        routes
    }

    fn register_return(
        &mut self,
        config: &RuntimeConfig,
        id: Uuid,
        spec: &RuleSpec,
    ) -> Result<(), &'static str> {
        let [hop] = spec.hops.as_slice() else {
            return Err("reverse requires a single local exit");
        };
        let extension = config.assigned_reverse.contains(&hop.scheme);
        if (!extension && hop.scheme != "tls")
            || hop.grant_id.is_some()
            || hop.proof.is_some()
            || !hop.via_endpoint.is_empty()
            || !hop.pinned_spki_sha256.is_empty()
            || (!extension && !hop.pro_extensions.is_empty())
            || spec.targets.len() != 1
            || spec.pro_extensions.contains_key(SIGNED_PEER_CAPABILITY)
        {
            return Err("invalid reverse transport placement");
        }
        let assignment = spec
            .tunnel_assignment
            .as_ref()
            .ok_or("missing return assignment")?;
        let local = assignment.role == i32::from(TunnelRole::Ingress);
        let ingress = if local {
            if !config
                .tunnel_listens
                .iter()
                .any(|cfg| cfg.scheme == hop.scheme)
            {
                return Err("reverse ingress requires the assigned transport listener");
            }
            config.node_id
        } else {
            let [peer] = assignment.predecessor_node_ids.as_slice() else {
                return Err("expected one pinned ingress");
            };
            Uuid::parse_str(peer).map_err(|_| "invalid return peer")?
        };
        let endpoint = TunnelEndpoint {
            scheme: hop.scheme.clone(),
            endpoint: hop.endpoint.clone(),
            server_name: Some(hop.server_name.clone()),
            via_endpoint: None,
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: HashMap::new(),
        };
        relvo_transport::registry::validate_assigned_address(&endpoint, ingress)
            .map_err(|_| "return connection requires the signed ingress identity")?;
        if local {
            self.return_entries.insert(
                id,
                ReturnPeer::new(
                    Uuid::parse_str(&hop.node_id).map_err(|_| "invalid exit id")?,
                    &hop.scheme,
                ),
            );
        } else {
            // One dial target per node pair. The v1 registration carries a rule
            // ID as a hint only. The actual request selects the authorized rule.
            self.return_exits
                .entry(ReturnPeer::new(ingress, &hop.scheme))
                .or_insert((id, endpoint));
        }
        Ok(())
    }

    pub(super) fn belongs_to(&self, generation: &Snapshot) -> bool {
        self.version == generation.config_version && self.epoch == generation.cluster_epoch
    }

    pub(super) fn disposition(&self, id: Uuid) -> Disposition {
        if let Some(reason) = self.rejected.get(&id) {
            Disposition::Reject(reason)
        } else if self.receivers.contains_key(&id) {
            Disposition::Receiver
        } else {
            Disposition::Ingress
        }
    }

    pub(super) fn stage(&self, id: Uuid) -> Option<relvo_proto::stage::Stage> {
        self.receivers.get(&id)?.stage
    }

    pub(super) fn selector(&self, id: Uuid) -> Option<&dyn relvo_core::TargetSelector> {
        self.receivers.get(&id)?.selector.as_deref()
    }

    pub(super) fn relay(
        &self,
        scheme: &str,
        peer: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        let receiver = self.authorized(scheme, peer, frame)?;
        let Destination::Relay {
            next_node,
            endpoint,
            targets,
        } = &receiver.destination
        else {
            return None;
        };
        targets
            .contains(&frame.target)
            .then_some((*next_node, endpoint.as_ref()))
    }

    pub(super) fn egress(
        &self,
        scheme: &str,
        peer: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        let receiver = self.authorized(scheme, peer, frame)?;
        let Destination::Egress(targets) = &receiver.destination else {
            return None;
        };
        targets.get(&frame.target)
    }

    fn authorized(
        &self,
        scheme: &str,
        peer: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&Receiver> {
        let receiver = self.receivers.get(&frame.rule_id)?;
        (frame.cmd == receiver.cmd
            && self.grants.permits(frame, receiver.sends_proxy)
            && receiver.scheme == scheme
            && receiver.peers.contains(&peer?)
            && receiver.stage.map(|s| s.plan) == frame.plan
            // The dispatcher consumes the incoming edge before consulting us.
            && receiver.stage.is_none_or(|s| s.remaining == frame.hop_ttl))
        .then_some(receiver)
    }

    pub(super) fn role_counts(&self) -> (usize, usize) {
        let relays = self
            .receivers
            .values()
            .filter(|r| matches!(r.destination, Destination::Relay { .. }))
            .count();
        (relays, self.receivers.len() - relays)
    }
}

fn validate_mode(spec: &RuleSpec) -> Result<(), &'static str> {
    if !matches!(
        TunnelDirection::try_from(spec.tunnel_direction),
        Ok(TunnelDirection::Unspecified | TunnelDirection::Forward | TunnelDirection::Reverse)
    ) || !matches!(
        MatcherType::try_from(spec.matcher_type),
        Ok(MatcherType::Unspecified | MatcherType::Port)
    ) {
        return Err("unsupported matcher or direction on signed tunnel");
    }
    CutoffMode::try_from(spec.cutoff_mode).map_err(|_| "invalid signed cutoff mode")?;
    Ok(())
}

fn receiver_for(
    config: &RuntimeConfig,
    recipient: &str,
    spec: &RuleSpec,
    egress: Option<&EgressRulePolicy>,
    channel: &mut Option<[u8; 32]>,
) -> Result<Option<Receiver>, &'static str> {
    let assignment = spec
        .tunnel_assignment
        .as_ref()
        .ok_or("missing signed tunnel role")?;
    let role = relvo_proto::validate_tunnel_assignment(spec, recipient)?;
    let stage = relvo_proto::stage::Stage::for_recipient(spec, role)?;
    validate_mode(spec)?;
    let sends_proxy = ProxyModes::from_spec(spec)?.sends_header();
    let hops = build_hops(spec).map_err(|_| "invalid hop in signed route")?;
    let selector = selection::check_signed_hops(config, role, spec, &hops)?;
    if let (Some(verified), Some(plan)) = (selector.as_ref(), stage)
        && spec.protocol == i32::from(relvo_proto::v1::Protocol::Udp)
        && verified.datagram_plan() == Some(plan.plan)
    {
        *channel = verified.datagram_authority();
    }
    if (role == TunnelRole::Egress) != egress.is_some() {
        return Err("signed tunnel role and egress policy disagree");
    }
    if role == TunnelRole::Ingress {
        return Ok(None);
    }
    let (local, rest) = hops.split_first().ok_or("missing local receiver")?;
    let reverse = spec.tunnel_direction == i32::from(TunnelDirection::Reverse);
    if !reverse
        && !config
            .websocket_listeners
            .accepts(&local.scheme, &local.endpoint)
    {
        return Err("signed WebSocket path or audience differs from local listener");
    }
    if !reverse
        && !config
            .tunnel_listens
            .iter()
            .any(|l| l.scheme == local.scheme)
    {
        return Err("signed tunnel role has no configured listener for its transport");
    }
    let peers = assignment
        .predecessor_node_ids
        .iter()
        .map(|p| Uuid::parse_str(p))
        .collect::<Result<HashSet<_>, _>>()
        .map_err(|_| "invalid signed predecessor")?;
    let [target] = spec.targets.as_slice() else {
        return Err("signed tunnel requires one target");
    };
    if !valid_target_host(&target.host) {
        return Err("invalid signed tunnel target host");
    }
    let ports = expand_rule_ports(spec, target.port, 256)
        .map_err(|_| "invalid signed tunnel port mapping")?;
    let mut targets = HashMap::new();
    for (_, port) in ports {
        if port == 25 {
            return Err("tunnel target port 25 is blocked");
        }
        let host_port = if target.host.contains(':') {
            format!("[{}]:{port}", target.host)
        } else {
            format!("{}:{port}", target.host)
        };
        targets.insert(host_port, port);
    }
    let destination = match role {
        TunnelRole::Relay => {
            let next = rest.first().ok_or("signed relay has no next hop")?;
            Destination::Relay {
                next_node: next.node_id,
                endpoint: Box::new(tunnel_endpoint_of(next)),
                targets: targets.into_keys().collect(),
            }
        }
        TunnelRole::Egress => {
            let policy = egress.ok_or("signed egress has no egress policy")?;
            egress_destination(spec, target, policy, targets, sends_proxy)?
        }
        _ => return Err("invalid signed receiver role"),
    };
    Ok(Some(Receiver {
        selector,
        stage,
        sends_proxy,
        cmd: if spec.protocol == i32::from(relvo_proto::v1::Protocol::Udp) {
            FrameCmd::UdpMux
        } else {
            FrameCmd::TcpConnect
        },
        scheme: if reverse {
            relvo_core::tunnel_server::return_scheme(&local.scheme)
        } else {
            local.scheme.clone()
        },
        peers,
        destination,
    }))
}

fn egress_destination(
    spec: &RuleSpec,
    target: &relvo_proto::v1::TargetSpec,
    policy: &EgressRulePolicy,
    targets: HashMap<String, u16>,
    sends_proxy: bool,
) -> Result<Destination, &'static str> {
    if policy.rule_id != spec.rule_id
        || policy.lifecycle_state != spec.lifecycle_state
        || policy.version != spec.version
        || policy.guard != spec.guard
        || policy.outbound_proxy_proto != spec.outbound_proxy_proto
    {
        return Err("egress policy does not match active signed rule");
    }
    let bind_ip = policy
        .egress_bind_ip
        .as_deref()
        .map(str::parse::<IpAddr>)
        .transpose()
        .map_err(|_| "invalid egress bind IP")?
        .map(|ip| ip.to_canonical());
    let base = target_endpoint(target).map_err(|_| "invalid signed target DNS policy")?;
    if base.dns_policy == DnsPolicy::Unspecified
        && DnsPolicy::try_from(policy.default_dns_policy).is_err()
    {
        return Err("invalid signed egress default DNS policy");
    }
    let entries = targets
        .into_iter()
        .map(|(text, port)| {
            let mut endpoint = base.clone();
            endpoint.port = port;
            (
                text,
                EgressPolicy {
                    rule: policy.clone(),
                    target: endpoint,
                    egress_bind_ip: bind_ip,
                    proxy: sends_proxy.then_some(ShouldSendPp),
                },
            )
        })
        .collect();
    Ok(Destination::Egress(entries))
}
