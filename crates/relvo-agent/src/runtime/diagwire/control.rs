//! Verify the command against this session and the committed generation.
//! Resolve all addresses from local signed state; no wire-provided override
//! is passed to the dialer or used to register a listening socket.
use relvo_crypto::ed25519::{VerifyingKey, verify};
use relvo_proto::{
    SIGNED_PEER_CAPABILITY,
    diag::{HANDSHAKE_SECS, MAX_DURATION_SECS, PAYLOAD_BYTES, allows_edge, signing_input},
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

fn verify_command(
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
    if p.payload_bytes != PAYLOAD_BYTES
        || !(1..=MAX_DURATION_SECS).contains(&p.duration_secs)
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
        if self
            .config()
            .known_extensions
            .contains(SIGNED_PEER_CAPABILITY)
            || spec.tunnel_direction == i32::from(relvo_proto::v1::TunnelDirection::Reverse)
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
        let peer = match (p.operation(), disposition) {
            (DiagOperation::Start, Disposition::Ingress | Disposition::Receiver) => {
                id(&p.target_node_id)?
            }
            (DiagOperation::Prepare, Disposition::Receiver)
                if listening
                    && self.config().tunnel_listens.iter().any(|cfg| {
                        cfg.scheme == p.scheme
                            && self.diagnostic_endpoint(cfg).as_ref() == Some(&p.endpoint)
                    }) =>
            {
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
        route.hops = vec![hop];
        let job = Measurement {
            permit: p.clone(),
            route,
            peer,
            deadline,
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
            Err(code) => transfer::finish(sink, &ctx, p, Err(code)),
            Ok(None) => transfer::finish(sink, &ctx, p, Err(INVALID)),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/diag_wire/control.rs"]
mod tests;
