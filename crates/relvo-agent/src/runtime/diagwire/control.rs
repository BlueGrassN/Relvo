//! Verify the command against this session and the committed generation.
//! Resolve all addresses from local signed state; no wire-provided override
//! is passed to the dialer or used to register a listening socket.
use relvo_crypto::ed25519::{VerifyingKey, verify};
use relvo_proto::{
    diag::{HANDSHAKE_SECS, allows_edge, signing_input, valid_transfer},
    v1::{
        ControlEnvelope, DiagOperation, DiagThroughputCommand, DiagThroughputPermit,
        DiagThroughputReady, ErrorDetail, control_envelope::Payload,
    },
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;
use uuid::Uuid;

use super::{
    route,
    session::{INVALID, Lease, Measurement},
    transfer,
};
use crate::{
    diag::{DiagSink, ReplyContext},
    runtime::{AgentRuntime, compile::Disposition},
    snapshot::Snapshot,
};

fn id(value: &str) -> Result<Uuid, &'static str> {
    value
        .parse::<Uuid>()
        .ok()
        .filter(|v| !v.is_nil() && v.to_string() == value)
        .ok_or(INVALID)
}

fn valid_limits(p: &DiagThroughputPermit) -> bool {
    if p.operation() == DiagOperation::Listener {
        return p.protocol == "tcp"
            && p.duration_secs == 2
            && p.streams == 1
            && p.payload_bytes == 0
            && p.bandwidth_bps == 0
            && !p.listener_ip.is_empty()
            && p.next_node_id.is_empty();
    }
    p.listener_ip.is_empty()
        && valid_transfer(
            &p.protocol,
            p.streams,
            p.duration_secs,
            p.payload_bytes,
            p.bandwidth_bps,
        )
}

pub(super) fn verify_command(
    key: &VerifyingKey,
    snapshot: &Snapshot,
    envelope: &ControlEnvelope,
    command: &DiagThroughputCommand,
    p: &DiagThroughputPermit,
) -> Result<Instant, &'static str> {
    let sig = command
        .panel_signature
        .as_slice()
        .try_into()
        .map_err(|_| INVALID)?;
    verify(key, &signing_input(p), sig).map_err(|error| {
        tracing::warn!(%error,"invalid diagnostic command signature");
        INVALID
    })?;
    for field in [
        &p.message_id,
        &p.correlation_id,
        &p.probe_id,
        &p.task_id,
        &p.rule_id,
        &p.source_node_id,
        &p.target_node_id,
    ] {
        id(field)?;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| INVALID)?;
    let seconds = i64::try_from(now.as_secs()).map_err(|_| INVALID)?;
    if !p.next_node_id.is_empty()
        && (p.operation() != DiagOperation::Prepare
            || id(&p.next_node_id).is_err()
            || p.next_node_id == p.source_node_id
            || p.next_node_id == p.target_node_id)
        || !valid_limits(p)
        || p.cluster_epoch.is_empty()
        || p.cluster_epoch != snapshot.cluster_epoch
        || p.config_version != snapshot.config_version
        || p.snapshot_hash != snapshot.snapshot_hash
        || p.message_id != envelope.msg_id
        || p.correlation_id != envelope.correlation_id
        || !envelope.reply_to.is_empty()
        || p.issued_at_unix != envelope.sent_at_unix
        || p.issued_at_unix > seconds + 1
        || p.expires_at_unix <= seconds
        || p.expires_at_unix.checked_sub(p.issued_at_unix)
            != Some(i64::from(p.duration_secs) + HANDSHAKE_SECS)
    {
        return Err(INVALID);
    }
    let expires = Duration::from_secs(u64::try_from(p.expires_at_unix).map_err(|_| INVALID)?);
    Ok(Instant::now() + expires.saturating_sub(now))
}

impl AgentRuntime {
    pub(super) fn project_next(
        &self,
        spec: &relvo_proto::v1::RuleSpec,
        index: usize,
        selected: &str,
    ) -> Option<relvo_proto::v1::RuleSpec> {
        let members = relvo_proto::diag::adjacent(
            self.config().diagnostic_members.as_deref(),
            self.config().node_id,
            spec,
            index,
        )
        .ok()?;
        let mut member = members.into_iter().find(|hop| hop.node_id == selected)?;
        member.hop_index = u32::try_from(index).ok()?;
        let mut resolved = spec.clone();
        resolved.hops[index] = member;
        Some(resolved)
    }

    fn projected_probe(
        &self,
        spec: &relvo_proto::v1::RuleSpec,
        permit: &DiagThroughputPermit,
    ) -> Option<relvo_proto::v1::RuleSpec> {
        if spec
            .pro_extensions
            .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
            || spec
                .pro_extensions
                .contains_key(relvo_proto::SIGNED_GRANT_CAPABILITY)
        {
            return None;
        }
        if permit.operation() == DiagOperation::Start {
            return self.project_next(spec, permit.hop_index as usize, &permit.target_node_id);
        }
        if !permit.next_node_id.is_empty() {
            return self.project_next(spec, 1, &permit.next_node_id);
        }
        Some(spec.clone())
    }

    fn authorize_probe(
        &self,
        envelope: &ControlEnvelope,
        command: &DiagThroughputCommand,
        p: &DiagThroughputPermit,
        listening: bool,
    ) -> Result<Option<Lease>, &'static str> {
        let snapshot = self.current_snapshot().ok_or(INVALID)?;
        let deadline = verify_command(&self.store().verify_key(), &snapshot, envelope, command, p)?;
        let local = self.config().node_id.to_string();
        let rule_id = id(&p.rule_id)?;
        let spec = snapshot.rules.get(&rule_id).ok_or(INVALID)?;
        let projected = self.projected_probe(spec, p).ok_or(INVALID)?;
        let spec = &projected;
        if spec.tunnel_direction == i32::from(relvo_proto::v1::TunnelDirection::Reverse)
            || !allows_edge(spec, p, &local)
        {
            return Err(INVALID);
        }
        let disposition = self
            .tunnel_lifetime
            .routes
            .as_ref()
            .ok_or(INVALID)?
            .disposition(rule_id);
        let listener = self
            .config()
            .tunnel_listens
            .iter()
            .find(|cfg| {
                cfg.scheme == p.scheme
                    && self.diagnostic_endpoint(cfg).as_ref() == Some(&p.endpoint)
            })
            .map(|cfg| cfg.listen_addr);
        let peer = match (p.operation(), disposition) {
            (DiagOperation::Start, Disposition::Ingress | Disposition::Receiver) => {
                id(&p.target_node_id)?
            }
            (DiagOperation::Prepare, Disposition::Receiver) if listening && listener.is_some() => {
                id(&p.source_node_id)?
            }
            _ => return Err(INVALID),
        };
        let mut route = route::build_route_decision(spec).map_err(|error| {
            tracing::warn!(%error, "invalid local diagnostic edge");
            INVALID
        })?;
        let hop = route
            .hops
            .get(p.hop_index as usize)
            .cloned()
            .ok_or(INVALID)?;
        let next = if p.next_node_id.is_empty() {
            None
        } else {
            let next = route.hops.get(1).ok_or(INVALID)?;
            let outbound = DiagThroughputPermit {
                operation: DiagOperation::Start.into(),
                source_node_id: local.clone(),
                ingress_node_id: local.clone(),
                target_node_id: p.next_node_id.clone(),
                hop_index: 1,
                scheme: next.scheme.clone(),
                endpoint: next.endpoint.clone(),
                next_node_id: String::new(),
                ..p.clone()
            };
            if !allows_edge(spec, &outbound, &local) {
                return Err(INVALID);
            }
            Some(relvo_core::RouteDecision {
                hops: vec![next.clone()],
                ..route.clone()
            })
        };
        route.hops = vec![hop];
        let job = Measurement {
            permit: p.clone(),
            route,
            next,
            peer,
            deadline,
            listener,
            metrics: self.metrics_for(rule_id),
        };
        self.probes.reserve(job, self.diag_state())
    }

    pub(crate) fn handle_probe(
        &self,
        sink: &Arc<DiagSink>,
        envelope: &ControlEnvelope,
        command: &DiagThroughputCommand,
        listening: bool,
    ) {
        let Some(p) = &command.permit else {
            tracing::warn!("missing diagnostic permit");
            return;
        };
        let ctx = ReplyContext::from_envelope(envelope);
        if p.operation() == DiagOperation::Listener {
            self.handle_listener(sink, envelope, command, p);
            return;
        }
        let result = self.authorize_probe(envelope, command, p, listening);
        if let Err(reason) = &result {
            tracing::warn!(%reason,"rejected throughput authorization");
        }
        if p.operation() == DiagOperation::Prepare {
            let error = result.err().map(|code| ErrorDetail {
                code: code.into(),
                message: "receiving agent refused measurement".into(),
                ..Default::default()
            });
            sink(
                ctx.envelope(Payload::DiagThroughputReady(DiagThroughputReady {
                    task_id: p.task_id.clone(),
                    probe_id: p.probe_id.clone(),
                    ready: error.is_none(),
                    error,
                })),
            );
            return;
        }
        match result {
            Ok(Some(lease)) => transfer::start(
                lease,
                self.diag_state().clone(),
                self.diag_dialer(),
                sink.clone(),
                ctx,
            ),
            Err(code) => transfer::finish(sink, &ctx, p, 1, Err(code)),
            Ok(None) => transfer::finish(sink, &ctx, p, 1, Err(INVALID)),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/diag_wire/control.rs"]
mod tests;
