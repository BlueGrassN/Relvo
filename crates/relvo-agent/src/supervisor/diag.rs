//! Control-initiated diagnostic dispatch for the supervisor (`P0-1`).
//!
//! Echo and throughput requests resolve their route from the local
//! snapshot only (wire fields never derive dial targets — that rule
//! lives in `crate::diag::jobs`) and spawn `DiagJobs::run_*` tasks.
//! A request whose route cannot be resolved fails closed in-band
//! with a FAILED progress event so the panel does not hang.
//!
//! Reachability binds a real final-egress [`DiagnosticScope`] from
//! the local snapshot (route ending at this node + egress policy
//! whose target matches the request) and runs
//! `DiagJobs::run_reachability` for real; unknown/multi-hop-invalid
//! targets fail closed in-band (`reachable: false` + reason), never
//! faked. Ring-log requests are answered from the process-wide
//! tracing ring buffer (`crate::diag::ring`, installed at main
//! subscriber assembly) with since/level filters applied.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use relvo_core::RouteDecision;
use relvo_core::tunnel_server::EgressPolicy;
use relvo_diag::reachability::{AuthenticatedLeg, DiagnosticScope};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    ControlEnvelope, DiagProgressEvent, DiagStage, DiagTaskRequest, EgressRulePolicy, ErrorDetail,
    LogLevel, ReachabilityProbeRequest, ReachabilityProbeResult, RingLogEntry, RingLogRequest,
    RingLogSnapshot,
};
use uuid::Uuid;

use crate::diag::ring;
use crate::diag::{DiagSink, ReplyContext};
use crate::runtime::AgentRuntime;

fn failed_progress(ctx: &ReplyContext, task_id: &str, message: &str) -> ControlEnvelope {
    ctx.envelope(Payload::DiagProgressEvent(DiagProgressEvent {
        task_id: task_id.to_owned(),
        seq: 0,
        completed: true,
        throughput_mbps: 0.0,
        segments: Vec::new(),
        error: Some(ErrorDetail {
            code: "diag_failed".to_owned(),
            message: message.to_owned(),
            ..Default::default()
        }),
        stage_state: DiagStage::Failed as i32,
    }))
}

/// `DiagTaskRequest` → snapshot route for `rule_id` → spawn `run_echo`.
/// The initiating node is both ingress and local-leg originator.
pub(super) fn dispatch_echo(
    runtime: &AgentRuntime,
    sink: &Arc<DiagSink>,
    envelope: &ControlEnvelope,
    req: &DiagTaskRequest,
) {
    let ctx = ReplyContext::from_envelope(envelope);
    let local = runtime.config().node_id.to_string();
    let route = Uuid::parse_str(&req.rule_id)
        .ok()
        .and_then(|rule_id| runtime.route_decision(rule_id));
    let Some(route) = route else {
        tracing::warn!(
            task_id = %req.task_id,
            "diag echo request has no local route decision; failing closed"
        );
        (sink)(failed_progress(
            &ctx,
            &req.task_id,
            "no route decision for rule on this node",
        ));
        return;
    };
    let jobs = runtime.diag_jobs(sink.clone());
    let req = req.clone();
    tokio::spawn(async move {
        if let Err(error) = jobs.run_echo(&ctx, &req, &route, &local, &local).await {
            tracing::warn!(error = %error, task_id = %req.task_id, "diag echo job failed");
        }
    });
}

/// Snapshot-derived final-egress binding for one reachability probe.
struct FinalEgressBinding {
    rule_id: Uuid,
    route: RouteDecision,
    egress_rule: EgressRulePolicy,
    ingress: String,
    verified_peer: String,
}

/// Resolve `(route, egress, ingress, verified_peer)` for a probe
/// whose target matches the route target and whose route ends at
/// `local`. For
/// multi-hop final egress the ingress is the rule-id placeholder
/// (predecessor derived from the route itself); single-hop final
/// egress needs the true registered ingress, which the supervisor
/// cannot read — fail closed rather than guess a verified peer.
fn final_egress_binding(
    route: &RouteDecision,
    egress_rule: &EgressRulePolicy,
    local: Uuid,
    req: &ReachabilityProbeRequest,
) -> Result<FinalEgressBinding, &'static str> {
    let target = route
        .target
        .as_ref()
        .ok_or("route has no target for reachability")?;
    if target.host != req.host || u32::from(target.port) != req.port {
        return Err("probe target does not match snapshot route target");
    }
    if route.hops.len() < 2 {
        return Err("single-hop final egress ingress unknown on control channel");
    }
    if route.hops.last().is_none_or(|hop| hop.node_id != local) {
        return Err("local node is not the final egress for this route");
    }
    let predecessor = route.hops[route.hops.len() - 2].node_id;
    Ok(FinalEgressBinding {
        rule_id: route.rule_id,
        route: route.clone(),
        egress_rule: egress_rule.clone(),
        ingress: route.rule_id.to_string(),
        verified_peer: predecessor.to_string(),
    })
}

/// Build the snapshot egress policy exactly as the tunnel policy
/// generation does (`runtime::policy`): rule + first route target +
/// parsed bind IP, no proxy. Invalid bind IP fails closed.
fn build_egress_policy(binding: &FinalEgressBinding) -> Result<EgressPolicy, &'static str> {
    let target = binding
        .route
        .target
        .clone()
        .ok_or("route has no target for reachability")?;
    let egress_bind_ip = match &binding.egress_rule.egress_bind_ip {
        None => None,
        Some(text) => Some(
            text.trim()
                .parse::<IpAddr>()
                .map_err(|_| "invalid egress_bind_ip in snapshot egress policy")?
                .to_canonical(),
        ),
    };
    Ok(EgressPolicy {
        rule: binding.egress_rule.clone(),
        target,
        egress_bind_ip,
        proxy: None,
    })
}

fn unreachable_reply(sink: &Arc<DiagSink>, ctx: &ReplyContext, probe_id: &str, message: &str) {
    (sink)(
        ctx.envelope(Payload::ReachabilityProbeResult(ReachabilityProbeResult {
            probe_id: probe_id.to_owned(),
            reachable: false,
            latency_ms: 0.0,
            resolved_ip: String::new(),
            error_message: message.to_owned(),
            ..Default::default()
        })),
    );
}

/// `ReachabilityProbeRequest` → snapshot final-egress binding →
/// spawn `run_reachability`. The control channel is authenticated
/// to the panel; this node dials only when the snapshot proves it
/// is the final egress for a route whose target matches the probe.
pub(super) fn dispatch_reachability(
    runtime: &AgentRuntime,
    sink: &Arc<DiagSink>,
    envelope: &ControlEnvelope,
    req: &ReachabilityProbeRequest,
) {
    let ctx = ReplyContext::from_envelope(envelope);
    let local = runtime.config().node_id;
    let mut found: Option<FinalEgressBinding> = None;
    let mut reason = "no snapshot egress route for probe target on this node";
    if let Some(snapshot) = runtime.current_snapshot() {
        for (rule_id, egress_rule) in &snapshot.egress {
            let Some(route) = runtime.route_decision(*rule_id) else {
                continue;
            };
            match final_egress_binding(&route, egress_rule, local, req) {
                Ok(binding) => {
                    found = Some(binding);
                    break;
                }
                Err(why) => reason = why,
            }
        }
    }
    let Some(binding) = found else {
        tracing::warn!(
            probe_id = %req.probe_id,
            reason,
            "reachability probe has no final-egress binding; failing closed in-band"
        );
        unreachable_reply(sink, &ctx, &req.probe_id, reason);
        return;
    };
    let state = runtime.diag_state().clone();
    let dns = runtime.dns().clone();
    let task_sink = sink.clone();
    let jobs = runtime.diag_jobs(sink.clone());
    let local_id = local.to_string();
    let req = req.clone();
    tokio::spawn(async move {
        let policy = match build_egress_policy(&binding) {
            Ok(policy) => policy,
            Err(message) => {
                tracing::warn!(probe_id = %req.probe_id, message, "reachability egress policy unusable; failing closed");
                unreachable_reply(&task_sink, &ctx, &req.probe_id, message);
                return;
            }
        };
        let metrics = match state.metrics_for(binding.rule_id) {
            Ok(metrics) => metrics,
            Err(error) => {
                tracing::warn!(error = %error, probe_id = %req.probe_id, "reachability metrics unavailable; failing closed");
                unreachable_reply(
                    &task_sink,
                    &ctx,
                    &req.probe_id,
                    "reachability diagnostic scope unavailable on this node",
                );
                return;
            }
        };
        let gate = state.gate().clone();
        // `Incoming` leg: `reachability()` never uses the socket
        // address (only `authorize_frame` does, not on this path);
        // it selects the final-egress edge identity from the
        // snapshot. The unspecified address is an inert placeholder.
        let leg = AuthenticatedLeg::Incoming(SocketAddr::from(([0_u8, 0, 0, 0], 0)));
        let scope = match DiagnosticScope::bind_with_gate(
            &binding.route,
            &binding.ingress,
            &local_id,
            &binding.verified_peer,
            leg,
            &gate,
            &metrics,
        ) {
            Ok(scope) => scope,
            Err(error) => {
                tracing::warn!(error = %error, probe_id = %req.probe_id, "reachability diagnostic scope bind failed; failing closed");
                unreachable_reply(
                    &task_sink,
                    &ctx,
                    &req.probe_id,
                    "reachability diagnostic scope unavailable on this node",
                );
                return;
            }
        };
        if let Err(error) = jobs
            .run_reachability(&ctx, &scope, &req, &policy, &dns)
            .await
        {
            tracing::warn!(error = %error, probe_id = %req.probe_id, "reachability job failed");
        }
    });
}

/// `RingLogRequest` → snapshot from the global tracing ring buffer,
/// replied with request correlation. Node id in the snapshot is
/// this node's snapshot identity, never the wire-requested id.
pub(super) fn dispatch_ring_log(
    runtime: &AgentRuntime,
    sink: &Arc<DiagSink>,
    envelope: &ControlEnvelope,
    req: &RingLogRequest,
) {
    let ctx = ReplyContext::from_envelope(envelope);
    let min_level = match req.min_level {
        x if x == LogLevel::Trace as i32 => Some(tracing::Level::TRACE),
        x if x == LogLevel::Debug as i32 => Some(tracing::Level::DEBUG),
        x if x == LogLevel::Info as i32 => Some(tracing::Level::INFO),
        x if x == LogLevel::Warn as i32 => Some(tracing::Level::WARN),
        x if x == LogLevel::Error as i32 => Some(tracing::Level::ERROR),
        _ => None,
    };
    let max = usize::try_from(req.max_entries).unwrap_or(usize::MAX);
    let records = ring::global().entries_since(req.since_unix, min_level, max);
    let entries: Vec<RingLogEntry> = records
        .into_iter()
        .map(|record| {
            let log_level = match record.level {
                tracing::Level::TRACE => LogLevel::Trace,
                tracing::Level::DEBUG => LogLevel::Debug,
                tracing::Level::INFO => LogLevel::Info,
                tracing::Level::WARN => LogLevel::Warn,
                tracing::Level::ERROR => LogLevel::Error,
            };
            RingLogEntry {
                timestamp_unix: record.timestamp_unix,
                target: record.target,
                message: record.message,
                log_level: log_level as i32,
            }
        })
        .collect();
    tracing::debug!(
        node_id = %req.node_id,
        entries = entries.len(),
        "ring log snapshot served"
    );
    (sink)(ctx.envelope(Payload::RingLogSnapshot(RingLogSnapshot {
        node_id: runtime.config().node_id.to_string(),
        entries,
    })));
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::time::Duration;

    use relvo_core::dns::DnsResolver;
    use relvo_core::{ResolvedHop, TargetEndpoint};
    use relvo_diag::reachability::DiagnosticGate;
    use relvo_proto::v1::{DnsPolicy, RouteLifecycleState};
    use relvo_transport::registry::TransportRegistry;

    use super::*;
    use crate::diag::jobs::dialer_for_registry;
    use crate::diag::{DiagJobs, DiagState};

    fn uuid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn route(host: &str, port: u16, hops: Vec<Uuid>) -> RouteDecision {
        RouteDecision {
            rule_id: uuid(0x1004),
            hops: hops
                .into_iter()
                .enumerate()
                .map(|(index, node_id)| ResolvedHop {
                    hop_index: u32::try_from(index).unwrap_or(u32::MAX),
                    node_id,
                    scheme: "fixture".into(),
                    endpoint: "enrolled.invalid:443".into(),
                    via_endpoint: None,
                    server_name: None,
                    pinned_spki_sha256: None,
                    tunnel_credential: None,
                    grant: None,
                    pro_extensions: std::collections::HashMap::new(),
                })
                .collect(),
            target: Some(TargetEndpoint {
                host: host.into(),
                port,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: true,
            }),
            pro_extensions: std::collections::HashMap::new(),
        }
    }

    fn egress_rule() -> EgressRulePolicy {
        EgressRulePolicy {
            rule_id: uuid(0x1004).to_string(),
            lifecycle_state: i32::from(RouteLifecycleState::Active),
            ..Default::default()
        }
    }

    fn probe(host: &str, port: u16) -> ReachabilityProbeRequest {
        ReachabilityProbeRequest {
            probe_id: "probe-1".into(),
            host: host.into(),
            port: u32::from(port),
            timeout_ms: 3000,
        }
    }

    #[test]
    fn binding_rejects_single_hop_and_non_final_egress() {
        let local = uuid(0x1002);
        let single = route("127.0.0.1", 443, vec![local]);
        assert!(
            final_egress_binding(&single, &egress_rule(), local, &probe("127.0.0.1", 443)).is_err()
        );
        let not_final = route("127.0.0.1", 443, vec![uuid(0x1001), uuid(0x1003)]);
        assert!(
            final_egress_binding(&not_final, &egress_rule(), local, &probe("127.0.0.1", 443))
                .is_err()
        );
        let mismatch = route("127.0.0.1", 443, vec![uuid(0x1001), local]);
        assert!(
            final_egress_binding(&mismatch, &egress_rule(), local, &probe("127.0.0.1", 8443))
                .is_err()
        );
    }

    #[tokio::test]
    async fn reachability_real_dial_succeeds() {
        // Loopback is unconditionally SSRF-forbidden in the egress
        // guard, so dial this host's LAN address (allowed with
        // allow_private_lan=true, as snapshot targets carry).
        let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        udp.connect("192.0.2.1:80").unwrap();
        let host_ip = udp.local_addr().unwrap().ip();
        if host_ip.is_loopback() {
            eprintln!("no non-loopback local address; skipping real-dial assert");
            return;
        }
        let host = host_ip.to_string();
        let listener = tokio::net::TcpListener::bind((host_ip, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = uuid(0x1002);
        let route = route(&host, port, vec![uuid(0x1001), local]);
        let binding =
            final_egress_binding(&route, &egress_rule(), local, &probe(&host, port)).unwrap();
        let policy = build_egress_policy(&binding).unwrap();
        let gate = Arc::new(DiagnosticGate::with_cooldown(Duration::ZERO));
        let state = Arc::new(DiagState::with_gate(gate.clone()));
        let metrics = state.metrics_for(binding.rule_id).unwrap();
        let scope = DiagnosticScope::bind_with_gate(
            &binding.route,
            &binding.ingress,
            &local.to_string(),
            &binding.verified_peer,
            AuthenticatedLeg::Incoming(SocketAddr::from(([0_u8, 0, 0, 0], 0))),
            &gate,
            &metrics,
        )
        .unwrap();
        let collected = Arc::new(Mutex::new(Vec::new()));
        let sink: Arc<DiagSink> = {
            let collected = collected.clone();
            Arc::new(move |env| collected.lock().unwrap().push(env))
        };
        let jobs = DiagJobs::new(state, sink, dialer_for_registry(TransportRegistry::new()));
        let ctx = ReplyContext {
            correlation_id: "corr-1".into(),
            reply_to: "msg-1".into(),
        };
        let dns = DnsResolver::new().unwrap();
        let result = jobs
            .run_reachability(&ctx, &scope, &probe(&host, port), &policy, &dns)
            .await
            .unwrap();
        assert!(result.reachable, "real dial must succeed: {result:?}");
        assert_eq!(result.resolved_ip, host);
        let envelopes = collected.lock().unwrap();
        assert!(envelopes.iter().any(|env| matches!(
            &env.payload,
            Some(Payload::ReachabilityProbeResult(r)) if r.reachable
        )));
        drop(listener);
    }
}
