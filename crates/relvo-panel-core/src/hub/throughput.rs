//! A measurement is authorized separately from forwarding. Pin both current
//! control sessions and signed projections through receiver readiness and
//! completion. Never retry a transfer with an old, unbound request.
use std::{sync::Arc, time::Duration};

use relvo_proto::diag::{
    HANDSHAKE_SECS, MAX_DURATION_SECS, PAYLOAD_BYTES, allows_edge, native_scheme, signing_input,
};
use relvo_proto::v1::{
    ControlEnvelope, DiagOperation, DiagProgressEvent, DiagStage, DiagThroughputCommand,
    DiagThroughputPermit, DiagThroughputRequest, ErrorDetail, TunnelDirection,
    control_envelope::Payload,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{
    Hub, NodeSnapshot, Slot, now_unix,
    pending::{Binding, ReplyKind},
    web::DiagViewer,
};
use crate::error::{ApiError, ErrorCode};

const CHANGED: &str = "node session or signed configuration changed, wait for synchronization";
const UPGRADE: &str = "upgrade both agents to support signed throughput diagnostics";
const MISMATCH: &str =
    "select adjacent nodes and the exact TLS or WSS endpoint of an active signed route";
const BUSY: &str = "diagnostic in progress or per-principal cooldown active";

fn failed(task: &str, message: &'static str) -> DiagProgressEvent {
    DiagProgressEvent {
        task_id: task.to_owned(),
        seq: 1,
        completed: true,
        stage_state: DiagStage::Failed as i32,
        error: Some(ErrorDetail {
            code: if message == UPGRADE {
                "diag_upgrade_required"
            } else {
                "diag_failed"
            }
            .into(),
            message: message.into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

struct Endpoint {
    id: Uuid,
    slot: Arc<Slot>,
    session: Uuid,
    version: u64,
    hash: [u8; 32],
}

impl Endpoint {
    async fn load(hub: &Hub, id: Uuid) -> Result<(Self, NodeSnapshot), &'static str> {
        let slot = hub.slot(id).ok_or("target agent is offline")?;
        let session = slot.diag_session.get().copied().flatten().ok_or(UPGRADE)?;
        let snapshot = hub.snapshot_for_slot(id, &slot).await.map_err(|e| {
            tracing::warn!(%id, error = %e, "cannot read signed diagnostic projection");
            CHANGED
        })?;
        let sent = hub.sent.get(&id).ok_or(CHANGED)?;
        if sent.snapshot.full_hash != snapshot.full_hash
            || sent.snapshot.config_version != snapshot.config_version
        {
            return Err(CHANGED);
        }
        Ok((
            Self {
                id,
                slot,
                session,
                version: snapshot.config_version,
                hash: sent.expected_hash,
            },
            snapshot,
        ))
    }

    fn current(&self, hub: &Hub) -> bool {
        hub.slot(self.id)
            .is_some_and(|slot| Arc::ptr_eq(&slot, &self.slot))
            && hub.sent.get(&self.id).is_some_and(|s| {
                s.snapshot.config_version == self.version && s.expected_hash == self.hash
            })
    }

    fn dispatch<'a>(
        &self,
        hub: &'a Hub,
        mut permit: DiagThroughputPermit,
        viewer: Option<DiagViewer>,
    ) -> Result<Waiter<'a>, ApiError> {
        let correlation = Uuid::new_v4().to_string();
        let message = Uuid::new_v4().to_string();
        permit.session_id = self.session.as_bytes().to_vec();
        permit.config_version = self.version;
        permit.snapshot_hash = self.hash.to_vec();
        permit.message_id.clone_from(&message);
        permit.correlation_id.clone_from(&correlation);
        let binding = viewer.map(|viewer| Binding {
            viewer,
            kind: ReplyKind::Progress,
            expected_id: permit.task_id.clone(),
        });
        let envelope = ControlEnvelope {
            msg_id: message.clone(),
            correlation_id: correlation.clone(),
            sent_at_unix: permit.issued_at_unix,
            payload: Some(Payload::DiagThroughputCommand(DiagThroughputCommand {
                panel_signature: hub.signer.sign(&signing_input(&permit)).to_vec(),
                permit: Some(permit),
            })),
            ..Default::default()
        };
        let rx = hub
            .pending
            .register_bound(self.id, &correlation, &message, binding)?;
        let waiter = Waiter {
            hub,
            correlation,
            message,
            rx,
        };
        self.slot.tx.try_send(envelope).map_err(|e| {
            tracing::warn!(node_id=%self.id,error=%e,"throughput command not queued");
            ApiError::new(
                ErrorCode::Conflict,
                "diagnostic control channel unavailable",
            )
        })?;
        Ok(waiter)
    }
}

struct Waiter<'a> {
    hub: &'a Hub,
    correlation: String,
    message: String,
    rx: mpsc::Receiver<ControlEnvelope>,
}

impl Waiter<'_> {
    async fn next(&mut self) -> Option<Payload> {
        let reply = self.rx.recv().await?;
        if reply.correlation_id != self.correlation || reply.reply_to != self.message {
            return None;
        }
        reply.payload
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.hub
            .pending
            .remove_pending(&self.correlation, &self.message);
    }
}

fn select_edge(
    source: Uuid,
    a: &NodeSnapshot,
    b: &NodeSnapshot,
    req: &DiagThroughputRequest,
) -> Option<(DiagThroughputPermit, u64)> {
    let scheme = native_scheme(&req.scheme)?;
    if req.streams != 1
        || !(1..=MAX_DURATION_SECS).contains(&req.duration_secs)
        || !req.tunnel_credential.is_empty()
    {
        return None;
    }
    let targets: std::collections::HashMap<_, _> =
        b.rules.iter().map(|r| (r.rule_id.as_str(), r)).collect();
    for rule in &a.rules {
        let Some(peer) = targets.get(rule.rule_id.as_str()) else {
            continue;
        };
        if rule.tunnel_direction == i32::from(TunnelDirection::Reverse)
            || rule.tunnel_direction != peer.tunnel_direction
            || rule.targets != peer.targets
            || rule.hops != peer.hops
            || rule.protocol != peer.protocol
        {
            continue;
        }
        for hop in &rule.hops {
            if hop.node_id != req.target_node_id
                || hop.endpoint != req.endpoint
                || (!req.server_name.is_empty() && req.server_name != hop.server_name)
                || (!req.via_endpoint.is_empty() && req.via_endpoint != hop.via_endpoint)
                || (!req.pinned_spki_sha256.is_empty()
                    && req.pinned_spki_sha256 != hop.pinned_spki_sha256)
            {
                continue;
            }
            let now = now_unix();
            let mut permit = DiagThroughputPermit {
                task_id: req.task_id.clone(),
                probe_id: Uuid::new_v4().to_string(),
                source_node_id: source.to_string(),
                target_node_id: req.target_node_id.clone(),
                ingress_node_id: source.to_string(),
                rule_id: rule.rule_id.clone(),
                rule_version: rule.version,
                hop_index: hop.hop_index,
                scheme: scheme.into(),
                endpoint: req.endpoint.clone(),
                duration_secs: req.duration_secs,
                payload_bytes: PAYLOAD_BYTES,
                issued_at_unix: now,
                expires_at_unix: now + i64::from(req.duration_secs) + HANDSHAKE_SECS,
                operation: DiagOperation::Start as i32,
                ..Default::default()
            };
            if !allows_edge(rule, &permit, &permit.source_node_id) {
                continue;
            }
            // Each node versions its own projection. An unrelated rule can
            // advance one node while the shared edge stays identical. Bind
            // both signed commands to the exact version of their audience.
            permit.operation = DiagOperation::Prepare as i32;
            permit.rule_version = peer.version;
            if allows_edge(peer, &permit, &permit.target_node_id) {
                return Some((permit, rule.version));
            }
        }
    }
    None
}

impl Hub {
    pub(crate) async fn throughput(
        &self,
        source: Uuid,
        req: DiagThroughputRequest,
        viewer: DiagViewer,
        wait: Duration,
    ) -> Result<DiagProgressEvent, ApiError> {
        tokio::time::timeout(wait, self.transfer(source, &req, viewer))
            .await
            .unwrap_or_else(|_| Ok(failed(&req.task_id, "throughput diagnostic timed out")))
    }

    async fn transfer(
        &self,
        source: Uuid,
        req: &DiagThroughputRequest,
        viewer: DiagViewer,
    ) -> Result<DiagProgressEvent, ApiError> {
        let failure = |reason| Ok(failed(&req.task_id, reason));
        let Ok(target) = req.target_node_id.parse::<Uuid>() else {
            return failure(MISMATCH);
        };
        if target == source || target.is_nil() {
            return failure(MISMATCH);
        }
        let (src, dst) = tokio::join!(Endpoint::load(self, source), Endpoint::load(self, target));
        let ((src, a), (dst, b)) = match (src, dst) {
            (Ok(s), Ok(d)) => (s, d),
            (Err(reason), _) | (_, Err(reason)) => return failure(reason),
        };
        let Some((mut permit, source_version)) = select_edge(source, &a, &b, req) else {
            return failure(MISMATCH);
        };
        permit.cluster_epoch = self.cluster_epoch().into();
        let current = || src.current(self) && dst.current(self);
        if !current() {
            return failure(CHANGED);
        }
        let mut readiness = dst.dispatch(self, permit.clone(), None)?;
        let Ok(Some(Payload::DiagThroughputReady(ready))) =
            tokio::time::timeout(Duration::from_secs(3), readiness.next()).await
        else {
            return failure("receiving agent did not confirm readiness");
        };
        drop(readiness);
        if !current() || ready.task_id != permit.task_id || ready.probe_id != permit.probe_id {
            return failure(CHANGED);
        }
        if !ready.ready || ready.error.is_some() {
            return failure(
                if ready.error.as_ref().is_some_and(|e| e.code == "diag_busy") {
                    BUSY
                } else {
                    "receiving agent rejected the signed route or listener"
                },
            );
        }
        permit.operation = DiagOperation::Start as i32;
        permit.rule_version = source_version;
        let mut progress = src.dispatch(self, permit, Some(viewer))?;
        while let Some(Payload::DiagProgressEvent(event)) = progress.next().await {
            if !current() || event.task_id != req.task_id {
                return failure(CHANGED);
            }
            if event.completed {
                if event.stage_state == DiagStage::Completed as i32
                    && event.error.is_none()
                    && event.throughput_mbps.is_finite()
                    && event.throughput_mbps > 0.0
                {
                    return Ok(event);
                }
                return failure(
                    if event.error.as_ref().is_some_and(|e| e.code == "diag_busy") {
                        BUSY
                    } else {
                        "sender could not complete the authenticated measurement"
                    },
                );
            }
        }
        failure("invalid or missing diagnostic reply")
    }
}
