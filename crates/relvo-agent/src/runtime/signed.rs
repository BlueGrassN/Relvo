//! Signed production tunnel admissions. A receiving node owns exactly its
//! assigned edge, not every edge carried for forwarding by the `RuleSpec`.
//! Only operator-bound, mutually authenticated transport listeners can admit
//! data. Diagnostics, federation and unauthenticated legs are separate grants.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

mod grants;
mod ingress;
pub(super) use grants::Ledger;
pub(super) use ingress::Ingress;

use relvo_core::dns::valid_target_host;
use relvo_core::port_range::expand_rule_ports;
use relvo_core::tunnel_server::{EgressPolicy, ShouldSendPp};
use relvo_core::{ResolvedHop, TunnelEndpoint};
use relvo_proto::v1::{
    CutoffMode, DnsPolicy, EgressRulePolicy, MatcherType, RouteLifecycleState, RuleSpec,
    TunnelDirection, TunnelRole,
};
use relvo_proto::{SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY};
use relvo_transport::frame::{FrameCmd, NextHopSpec, RvFrameHeader};
use uuid::Uuid;

use super::RuntimeConfig;
use super::compile::Disposition;
use super::policy::tunnel_endpoint_of;
use super::route::{build_hops, target_endpoint};
use crate::snapshot::Snapshot;

#[derive(Default)]
pub(super) struct SignedRoutes {
    pub(super) grants: Arc<grants::Grants>,
    receivers: HashMap<Uuid, Receiver>,
    pub(super) return_entries: HashMap<Uuid, Uuid>,
    pub(super) return_exits: HashMap<Uuid, (Uuid, TunnelEndpoint)>,
    rejected: HashMap<Uuid, &'static str>,
}

struct Receiver {
    cmd: FrameCmd,
    scheme: String,
    peers: HashSet<Uuid>,
    suffix: Vec<NextHopSpec>,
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
    pub(super) fn new(config: &RuntimeConfig, snapshot: &Snapshot, ledger: &mut Ledger) -> Self {
        let mut routes = Self::default();
        let mut grants = grants::Grants::default();
        ledger.prune();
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
            let prepared = receiver_for(config, &recipient, spec, snapshot.egress.get(&id))
                .and_then(|receiver| {
                    if spec.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY) {
                        grants.stage(config, &snapshot.cluster_epoch, id, spec, ledger)?;
                    }
                    if spec.tunnel_direction == i32::from(TunnelDirection::Reverse) {
                        routes.register_return(config, id, spec)?;
                    }
                    Ok(receiver)
                });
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
        if hop.scheme != "tls"
            || hop.grant_id.is_some()
            || hop.proof.is_some()
            || !hop.via_endpoint.is_empty()
            || !hop.pinned_spki_sha256.is_empty()
            || !hop.pro_extensions.is_empty()
            || spec.targets.len() != 1
            || spec.pro_extensions.contains_key(SIGNED_PEER_CAPABILITY)
        {
            return Err("invalid reverse TLS placement");
        }
        let assignment = spec
            .tunnel_assignment
            .as_ref()
            .ok_or("missing return assignment")?;
        let local = assignment.role == i32::from(TunnelRole::Ingress);
        let ingress = if local {
            if !config.tunnel_listens.iter().any(|cfg| cfg.scheme == "tls") {
                return Err("reverse ingress requires a TLS listener");
            }
            config.node_id
        } else {
            let [peer] = assignment.predecessor_node_ids.as_slice() else {
                return Err("expected one pinned ingress");
            };
            Uuid::parse_str(peer).map_err(|_| "invalid return peer")?
        };
        let endpoint = TunnelEndpoint {
            scheme: "tls".into(),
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
                Uuid::parse_str(&hop.node_id).map_err(|_| "invalid exit id")?,
            );
        } else {
            // One dial target per node pair. The v1 registration carries a rule
            // ID as a hint only. The actual request selects the authorized rule.
            self.return_exits.entry(ingress).or_insert((id, endpoint));
        }
        Ok(())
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
            && self.grants.permits(frame)
            && receiver.scheme == scheme
            && receiver.peers.contains(&peer?)
            && receiver.suffix == frame.remaining_hops)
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

fn next_hop(hop: &ResolvedHop) -> Result<NextHopSpec, &'static str> {
    Ok(NextHopSpec {
        next_node_id: hop.node_id,
        scheme_code: match hop.scheme.as_str() {
            "tls" => 2,
            "wss" => 3,
            _ => return Err("signed tunnel roles only permit TLS and WSS"),
        },
        endpoint: hop.endpoint.clone(),
        via_endpoint: hop.via_endpoint.clone(),
    })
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

fn check_signed_hops(
    config: &RuntimeConfig,
    role: TunnelRole,
    spec: &RuleSpec,
    hops: &[ResolvedHop],
) -> Result<(), &'static str> {
    use relvo_proto::weighted::WEIGHTED_TLS;
    if hops
        .iter()
        .any(|h| h.pro_extensions.contains_key(WEIGHTED_TLS))
        && (hops.len() != 1
            || role != TunnelRole::Ingress
            || config.selector_factory.is_none()
            || !config.known_extensions.contains(WEIGHTED_TLS)
            || spec.tunnel_direction != i32::from(TunnelDirection::Forward)
            || spec.protocol != i32::from(relvo_proto::v1::Protocol::Tcp)
            || spec.targets.len() != 1
            || !spec.pro_extensions.is_empty()
            || relvo_core::tcp::WeightedExits::from_hop(&hops[0])?.contains(config.node_id))
    {
        return Err("invalid weighted TLS assignment");
    }
    // The separately signed grant never substitutes for hop authentication.
    for hop in hops {
        if hop.tunnel_credential.is_some() {
            return Err("signed tunnels require certificate-only authentication");
        }
        if !matches!(hop.scheme.as_str(), "tls" | "wss") {
            if !config.known_extensions.contains(&hop.scheme) {
                return Err("unsupported private tunnel transport");
            }
            relvo_transport::registry::validate_assigned_address(
                &tunnel_endpoint_of(hop),
                hop.node_id,
            )
            .map_err(|_| "invalid assigned tunnel endpoint or server name")?;
        }
    }
    Ok(())
}

fn receiver_for(
    config: &RuntimeConfig,
    recipient: &str,
    spec: &RuleSpec,
    egress: Option<&EgressRulePolicy>,
) -> Result<Option<Receiver>, &'static str> {
    let assignment = spec
        .tunnel_assignment
        .as_ref()
        .ok_or("missing signed tunnel role")?;
    let role = relvo_proto::validate_tunnel_assignment(spec, recipient)?;
    validate_mode(spec)?;
    let hops = build_hops(spec).map_err(|_| "invalid hop in signed route")?;
    check_signed_hops(config, role, spec, &hops)?;
    if (role == TunnelRole::Egress) != egress.is_some() {
        return Err("signed tunnel role and egress policy disagree");
    }
    if role == TunnelRole::Ingress {
        return Ok(None);
    }
    let index = assignment
        .hop_index
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("missing signed hop position")?;
    let local = hops.get(index).ok_or("invalid signed hop position")?;
    let reverse = spec.tunnel_direction == i32::from(TunnelDirection::Reverse);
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
    let rest = &hops[index + 1..];
    let suffix = rest.iter().map(next_hop).collect::<Result<Vec<_>, _>>()?;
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
            egress_destination(spec, target, policy, targets)?
        }
        _ => return Err("invalid signed receiver role"),
    };
    Ok(Some(Receiver {
        cmd: if spec.protocol == i32::from(relvo_proto::v1::Protocol::Udp) {
            FrameCmd::UdpMux
        } else {
            FrameCmd::TcpConnect
        },
        scheme: if reverse {
            relvo_core::tunnel_server::RETURN_TLS.into()
        } else {
            local.scheme.clone()
        },
        peers,
        suffix,
        destination,
    }))
}

fn egress_destination(
    spec: &RuleSpec,
    target: &relvo_proto::v1::TargetSpec,
    policy: &EgressRulePolicy,
    targets: HashMap<String, u16>,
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
                    proxy: (policy.outbound_proxy_proto != 0 && policy.outbound_proxy_proto != 1)
                        .then_some(ShouldSendPp),
                },
            )
        })
        .collect();
    Ok(Destination::Egress(entries))
}
