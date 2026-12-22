//! Check a single installed TCP listener from its signed successor.
//! Never derive the port from an API request or connect to a DNS name.
use super::{control::verify_command, session::INVALID, transfer};
use crate::{
    diag::{DiagSink, ReplyContext},
    runtime::{AgentRuntime, compile::Disposition},
};
use relvo_proto::{
    diag::allows_edge,
    v1::{
        ControlEnvelope, DiagProgressEvent, DiagSegmentResult, DiagStage, DiagThroughputCommand,
        DiagThroughputPermit, Protocol, TunnelDirection, control_envelope::Payload,
    },
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};
use uuid::Uuid;

struct AuthorizedListener {
    deadline: Instant,
    addr: SocketAddr,
    permit: relvo_diag::reachability::DiagnosticPermit,
    revoked: tokio::sync::watch::Receiver<()>,
}

impl AgentRuntime {
    fn authorize_listener(
        &self,
        envelope: &ControlEnvelope,
        command: &DiagThroughputCommand,
        p: &DiagThroughputPermit,
    ) -> Result<AuthorizedListener, &'static str> {
        let snapshot = self.current_snapshot().ok_or(INVALID)?;
        let deadline = verify_command(&self.store().verify_key(), &snapshot, envelope, command, p)?;
        let local = self.config().node_id.to_string();
        let id = p.rule_id.parse::<Uuid>().map_err(|_| INVALID)?;
        let peer = p.source_node_id.parse::<Uuid>().map_err(|_| INVALID)?;
        let spec = snapshot.rules.get(&id).ok_or(INVALID)?;
        let routes = self.tunnel_lifetime.routes.as_ref().ok_or(INVALID)?;
        if !routes.belongs_to(&snapshot)
            || !matches!(routes.disposition(id), Disposition::Receiver)
            || !allows_edge(spec, p, &local)
            || spec.protocol != i32::from(Protocol::Tcp)
            || spec.tunnel_direction != i32::from(TunnelDirection::Forward)
            || spec
                .pro_extensions
                .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
            || spec
                .pro_extensions
                .contains_key(relvo_proto::SIGNED_GRANT_CAPABILITY)
            || spec.listen_port_start != spec.listen_port_end
        {
            return Err(INVALID);
        }
        let ip = p
            .listener_ip
            .parse::<IpAddr>()
            .map_err(|_| INVALID)?
            .to_canonical();
        let port = u16::try_from(spec.listen_port_start).map_err(|_| INVALID)?;
        // Private LAN is possible only for the actual, non-wildcard bind
        // independently present on this node's signed copy of the same rule.
        let bound = spec
            .listen_addr
            .parse::<IpAddr>()
            .map_err(|_| INVALID)?
            .to_canonical();
        let address = relvo_core::guard::validate_resolved_endpoint(
            SocketAddr::new(ip, port),
            bound == ip && !bound.is_unspecified(),
        )
        .map_err(|_| INVALID)?;
        let revoked = self.probes.claim_listener(p, peer)?;
        self.diag_state().admit_peer(peer).map_err(|_| INVALID)?;
        let permit = self
            .diag_state()
            .gate()
            .try_acquire()
            .map_err(|_| INVALID)?;
        Ok(AuthorizedListener {
            deadline,
            addr: address,
            permit,
            revoked,
        })
    }

    pub(super) fn handle_listener(
        &self,
        sink: &Arc<DiagSink>,
        envelope: &ControlEnvelope,
        command: &DiagThroughputCommand,
        p: &DiagThroughputPermit,
    ) {
        let ctx = ReplyContext::from_envelope(envelope);
        let Ok(AuthorizedListener {
            deadline,
            addr,
            permit,
            mut revoked,
        }) = self.authorize_listener(envelope, command, p)
        else {
            transfer::finish(sink, &ctx, p, 1, Err(INVALID));
            return;
        };
        let sink = sink.clone();
        let task_id = p.task_id.clone();
        let from_node_id = p.target_node_id.clone();
        let to_label = p.source_node_id.clone();
        tokio::spawn(async move {
            let _hold = permit;
            let start = Instant::now();
            if start >= deadline {
                return;
            }
            let reachable = tokio::select! {
                biased;
                _ = revoked.changed() => return,
                result = timeout_at(deadline.min(start + Duration::from_secs(2)), TcpStream::connect(addr)) => {
                    matches!(result, Ok(Ok(_)))
                }
            };
            let latency_ms = if reachable {
                start.elapsed().as_secs_f64() * 1000.0
            } else {
                0.0
            };
            sink(ctx.envelope(Payload::DiagProgressEvent(DiagProgressEvent {
                completed: true,
                seq: 1,
                task_id,
                stage_state: DiagStage::Completed.into(),
                segments: vec![DiagSegmentResult {
                    from_node_id,
                    to_label,
                    reachable,
                    latency_ms,
                    packet_loss_pct: if reachable { 0.0 } else { 100.0 },
                    ..Default::default()
                }],
                ..Default::default()
            })));
        });
    }
}
