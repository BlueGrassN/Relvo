//! A local sender probes only its installed successor. The accepted listener
//! independently authorizes this peer against the current signed predecessor set.
use relvo_core::{CoreError, RouteDecision, tunnel_server::diagnostic::AcceptedDiag};
use relvo_diag::reachability::{AuthenticatedLeg, DiagnosticScope};
use relvo_proto::{
    diag::{Members, native_scheme},
    v1::{
        DiagSegmentResult, DiagTaskRequest, HopSpec, RouteLifecycleState, RuleSpec,
        TunnelDirection, TunnelRole,
    },
};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use uuid::Uuid;

use super::{denied, route, transfer::Receiver};
use crate::runtime::{AgentRuntime, compile::Disposition, signed::SignedRoutes};
use crate::snapshot::{Snapshot, SnapshotStore};

pub(crate) struct EchoRoute {
    pub(crate) route: RouteDecision,
    observer: Option<Observer>,
}

struct Observer {
    members: Arc<dyn Members>,
    store: Arc<SnapshotStore>,
    generation: Weak<Snapshot>,
    member: HopSpec,
}

fn complete_rtt(segments: &[DiagSegmentResult], local: &str, peer: &str) -> Option<Duration> {
    let [point] = segments else { return None };
    if !point.reachable
        || point.from_node_id != local
        || point.to_label != peer
        || point.packet_loss_pct != 0.0
        || !point.error_message.is_empty()
    {
        return None;
    }
    Duration::try_from_secs_f64(point.latency_ms / 1000.0)
        .ok()
        .filter(|rtt| !rtt.is_zero() && *rtt <= Duration::from_secs(15))
}

impl EchoRoute {
    pub(crate) fn observe(&self, local: &str, segments: &[DiagSegmentResult]) {
        if let Some(watch) = &self.observer
            && let Some(rtt) = complete_rtt(segments, local, &watch.member.node_id)
            && let Some(current) = watch.store.current()
            && Weak::ptr_eq(&Arc::downgrade(&current), &watch.generation)
        {
            watch.members.observed_echo(&watch.member, rtt);
        }
    }
}

fn installed(routes: &SignedRoutes, rule: &RuleSpec, local: Uuid) -> Option<TunnelRole> {
    if rule.lifecycle_state != i32::from(RouteLifecycleState::Active)
        || rule.tunnel_direction == i32::from(TunnelDirection::Reverse)
        || rule.targets.len() != 1
        || !relvo_proto::requires_route_stage(rule)
        || rule
            .pro_extensions
            .contains_key(relvo_proto::SIGNED_GRANT_CAPABILITY)
        || rule
            .pro_extensions
            .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
        || rule
            .hops
            .iter()
            .any(|h| h.proof.is_some() || h.grant_id.is_some() || !h.tunnel_credential.is_empty())
    {
        return None;
    }
    let kind = relvo_proto::validate_tunnel_assignment(rule, &local.to_string()).ok()?;
    let id = rule.rule_id.parse().ok()?;
    match (kind, routes.disposition(id)) {
        (TunnelRole::Ingress, Disposition::Ingress)
        | (TunnelRole::Egress | TunnelRole::Relay, Disposition::Receiver) => Some(kind),
        _ => None,
    }
}

impl AgentRuntime {
    pub(crate) fn echo_route(&self, req: &DiagTaskRequest) -> Option<EchoRoute> {
        let snapshot = self.current_snapshot()?;
        let id = req.rule_id.parse::<Uuid>().ok()?;
        let spec = snapshot.rules.get(&id)?;
        let routes = self.tunnel_lifetime.routes.as_ref()?;
        let role = installed(routes, spec, self.config().node_id)?;
        let index = match role {
            TunnelRole::Ingress => 0,
            TunnelRole::Relay => 1,
            _ => return None,
        };
        let projected = self.project_next(spec, index, &req.next_node_id)?;
        let mut route = route::build_route_decision(&projected).ok()?;
        let target = route.target.as_ref()?;
        if !routes.belongs_to(&snapshot)
            || !req.include_hops
            || target.host != req.target_host
            || u32::from(target.port) != req.target_port
            || !(1..=8).contains(&req.probe_count)
            || !(1..=15000).contains(&req.timeout_ms)
        {
            return None;
        }
        let hop = route.hops.get(index)?.clone();
        native_scheme(&hop.scheme)?;
        route.hops = vec![hop];
        // Do not retain a complete generation while waiting on the network.
        let observer = self
            .config()
            .diagnostic_members
            .as_ref()
            .map(|members| Observer {
                members: members.clone(),
                store: self.store().clone(),
                generation: Arc::downgrade(&snapshot),
                member: projected.hops[index].clone(),
            });
        Some(EchoRoute { route, observer })
    }

    /// Local policy binding for a control-initiated final-target check.
    /// No data-plane authorization is inferred from this identity.
    pub(crate) fn egress_predecessor(&self, id: Uuid) -> Option<Uuid> {
        let snapshot = self.current_snapshot()?;
        let spec = snapshot.rules.get(&id)?;
        let routes = self.tunnel_lifetime.routes.as_ref()?;
        if !routes.belongs_to(&snapshot)
            || installed(routes, spec, self.config().node_id)? != TunnelRole::Egress
            || !snapshot.egress.contains_key(&id)
        {
            return None;
        }
        spec.tunnel_assignment
            .as_ref()?
            .predecessor_node_ids
            .first()?
            .parse()
            .ok()
    }
}

impl Receiver {
    pub(super) async fn echo(&self, diag: AcceptedDiag<'_>) -> Result<(), CoreError> {
        let invalid = || denied("no current adjacent diagnostic edge");
        let snapshot = self
            .store
            .current()
            .filter(|s| self.routes.belongs_to(s))
            .ok_or_else(invalid)?;
        let id = diag.header().rule_id;
        let spec = snapshot.rules.get(&id).ok_or_else(invalid)?;
        let peer = diag.peer_node_id().ok_or_else(invalid)?;
        let assigned = spec.tunnel_assignment.as_ref().ok_or_else(invalid)?;
        let hop = spec.hops.first().ok_or_else(invalid)?;
        if !matches!(
            installed(&self.routes, spec, self.local),
            Some(TunnelRole::Egress | TunnelRole::Relay)
        ) || !assigned.predecessor_node_ids.contains(&peer.to_string())
            || native_scheme(&hop.scheme) != Some(diag.scheme())
            || hop.endpoint != diag.endpoint()
        {
            return Err(invalid());
        }
        let mut route = route::build_route_decision(spec).map_err(|_| invalid())?;
        route.hops.truncate(1);
        let metrics = self.state.metrics_for(id)?;
        let source = peer.to_string();
        let scope = DiagnosticScope::bind_with_gate(
            &route,
            &source,
            &self.local.to_string(),
            &source,
            AuthenticatedLeg::Incoming(diag.peer()),
            self.state.gate(),
            &metrics,
        )?;
        self.state.admit_peer(peer)?;
        scope
            .serve_echo_accepted(diag, |accepted| {
                accepted
                    .peer_node_id()
                    .filter(|id| *id == peer)
                    .map(|id| id.to_string())
                    .ok_or_else(invalid)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_single_edge_measurements_reach_observers() {
        let valid = DiagSegmentResult {
            from_node_id: "local".into(),
            to_label: "next".into(),
            reachable: true,
            latency_ms: 0.125,
            handshake_rtt_ms: 80,
            ..Default::default()
        };
        let rtt = |rows: &[DiagSegmentResult]| complete_rtt(rows, "local", "next");
        assert_eq!(
            rtt(std::slice::from_ref(&valid)),
            Some(Duration::from_micros(125))
        );
        assert_eq!(rtt(&[]), None);
        assert_eq!(rtt(&[valid.clone(), valid.clone()]), None);
        for mutate in [
            (|row: &mut DiagSegmentResult| row.reachable = false) as fn(&mut DiagSegmentResult),
            |row| row.from_node_id = "other".into(),
            |row| row.to_label = "other".into(),
            |row| row.error_message = "closed".into(),
            |row| row.packet_loss_pct = 30.0,
            |row| row.packet_loss_pct = f64::NAN,
            |row| row.latency_ms = f64::NAN,
            |row| row.latency_ms = f64::INFINITY,
            |row| row.latency_ms = 0.0,
            |row| row.latency_ms = -2.7,
            |row| row.latency_ms = 15_001.0,
        ] {
            let mut invalid = valid.clone();
            mutate(&mut invalid);
            assert_eq!(rtt(&[invalid]), None);
        }
    }
}
