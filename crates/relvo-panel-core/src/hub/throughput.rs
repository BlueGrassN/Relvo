//! A measurement is authorized separately from forwarding. Pin both current
//! control sessions and signed projections through receiver readiness and
//! completion. Never retry a transfer with an old, unbound request.
mod listener;
use std::{sync::Arc, time::Duration};

use relvo_proto::diag::{
    HANDSHAKE_SECS, allows_edge, native_scheme, signing_input, valid_transfer,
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
    "select adjacent nodes and the exact TLS, WSS or CDN-WSS endpoint of an active signed route";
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

/// Reserve both roles atomically, including requests from different principals.
#[derive(Default)]
pub(super) struct Reservations(std::sync::Mutex<std::collections::HashSet<Uuid>>);

struct Reservation<'a>(&'a Reservations, Vec<Uuid>);

impl Reservations {
    fn reserve(&self, ids: impl Into<Vec<Uuid>>) -> Option<Reservation<'_>> {
        let pair = ids.into();
        let mut active = self.0.lock().ok()?;
        if pair.iter().any(|node| active.contains(node)) {
            return None;
        }
        active.extend(pair.iter().copied());
        Some(Reservation(self, pair))
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut active = self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for node in &self.1 {
            active.remove(node);
        }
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

    async fn prepare(
        &self,
        hub: &Hub,
        permit: DiagThroughputPermit,
    ) -> Result<Option<&'static str>, ApiError> {
        let mut readiness = self.dispatch(hub, permit.clone(), None)?;
        let Ok(Some(Payload::DiagThroughputReady(ready))) =
            tokio::time::timeout(Duration::from_secs(3), readiness.next()).await
        else {
            return Ok(Some("receiving agent did not confirm readiness"));
        };
        if ready.task_id != permit.task_id || ready.probe_id != permit.probe_id {
            return Ok(Some(CHANGED));
        }
        if !ready.ready || ready.error.is_some() {
            return Ok(Some(
                if ready.error.as_ref().is_some_and(|e| e.code == "diag_busy") {
                    BUSY
                } else {
                    "receiving agent rejected the signed route or listener"
                },
            ));
        }
        Ok(None)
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
    members: Option<&dyn relvo_proto::diag::Members>,
    source: Uuid,
    a: &NodeSnapshot,
    b: &NodeSnapshot,
    req: &DiagThroughputRequest,
) -> Option<(DiagThroughputPermit, u64, u32)> {
    let scheme = native_scheme(&req.scheme)?;
    if !valid_transfer(
        &req.protocol,
        req.streams,
        req.duration_secs,
        req.max_bytes,
        req.bandwidth_bps,
    ) || !req.tunnel_credential.is_empty()
    {
        return None;
    }
    let targets: std::collections::HashMap<_, _> =
        b.rules.iter().map(|r| (r.rule_id.as_str(), r)).collect();
    for rule in &a.rules {
        if !req.rule_id.is_empty() && req.rule_id != rule.rule_id {
            continue;
        }
        let Some(peer) = targets.get(rule.rule_id.as_str()) else {
            continue;
        };
        if rule.tunnel_direction == i32::from(TunnelDirection::Reverse)
            || rule.tunnel_direction != peer.tunnel_direction
            || rule.targets != peer.targets
            || rule.protocol != peer.protocol
        {
            continue;
        }
        let stage = |r: &relvo_proto::v1::RuleSpec| {
            relvo_proto::stage::Stage::parse(r.pro_extensions.get(relvo_proto::stage::CAPABILITY)?)
                .ok()
        };
        let (Some(sender), Some(receiver)) = (stage(rule), stage(peer)) else {
            continue;
        };
        if sender.plan != receiver.plan
            || receiver.remaining.checked_add(1) != Some(sender.remaining)
        {
            continue;
        }
        let Some(index) = rule.hops.len().checked_sub(1) else {
            continue;
        };
        let Ok(choices) = relvo_proto::diag::adjacent(members, source, rule, index) else {
            continue;
        };
        for mut hop in choices {
            hop.hop_index = u32::try_from(index).ok()?;
            if !peer
                .hops
                .first()
                .is_some_and(|inbound| relvo_proto::diag::same_member(inbound, &hop))
            {
                continue;
            }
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
                payload_bytes: req.max_bytes,
                protocol: req.protocol.clone(),
                streams: req.streams,
                bandwidth_bps: req.bandwidth_bps,
                issued_at_unix: now,
                expires_at_unix: now + i64::from(req.duration_secs) + HANDSHAKE_SECS,
                operation: DiagOperation::Start as i32,
                ..Default::default()
            };
            let mut projected = rule.clone();
            projected.hops[index] = hop.clone();
            if !allows_edge(&projected, &permit, &permit.source_node_id) {
                continue;
            }
            // Each node versions its own projection. An unrelated rule can
            // advance one node while the shared edge stays identical. Bind
            // both signed commands to the exact version of their audience.
            permit.operation = DiagOperation::Prepare as i32;
            permit.rule_version = peer.version;
            permit.hop_index = 0;
            if allows_edge(peer, &permit, &permit.target_node_id) {
                return Some((permit, rule.version, hop.hop_index));
            }
        }
    }
    None
}

impl Hub {
    fn commands(
        &self,
        endpoints: &[(Endpoint, NodeSnapshot)],
        hops: &[relvo_proto::v1::HopSpec],
        req: &DiagThroughputRequest,
    ) -> Option<(DiagThroughputPermit, Vec<DiagThroughputPermit>)> {
        let mut start = None;
        let mut prepares = Vec::new();
        let id = Uuid::new_v4().to_string();
        let issued = now_unix();
        for (index, pair) in endpoints.windows(2).enumerate() {
            let mut edge = req.clone();
            if let Some(hop) = hops.get(index) {
                edge.endpoint.clone_from(&hop.endpoint);
                edge.scheme.clone_from(&hop.scheme);
                edge.target_node_id.clone_from(&hop.node_id);
            }
            let (mut permit, version, ordinal) = select_edge(
                self.diagnostic_members.get().map(AsRef::as_ref),
                pair[0].0.id,
                &pair[0].1,
                &pair[1].1,
                &edge,
            )?;
            permit.cluster_epoch = self.cluster_epoch().into();
            permit.probe_id.clone_from(&id);
            permit.issued_at_unix = issued;
            permit.expires_at_unix = issued + i64::from(req.duration_secs) + HANDSHAKE_SECS;
            if index == 0 {
                start = Some(DiagThroughputPermit {
                    operation: DiagOperation::Start.into(),
                    rule_version: version,
                    hop_index: ordinal,
                    ..permit.clone()
                });
            }
            if let Some((next, _)) = endpoints.get(index + 2) {
                permit.next_node_id = next.id.to_string();
            }
            prepares.push(permit);
        }
        Some((start?, prepares))
    }

    async fn publish_measurement(
        &self,
        source: Uuid,
        viewer: DiagViewer,
        event: &DiagProgressEvent,
    ) {
        let projection = super::web::project_diag_progress(event, self.snapshots.path_limit());
        if let Ok(mut payload) = serde_json::to_value(projection) {
            super::web::mark_viewer(&mut payload, Some(viewer));
            super::handlers::publish(self, "diag.progress", Some(source), payload).await;
        }
    }

    pub(crate) async fn throughput(
        &self,
        source: Uuid,
        req: DiagThroughputRequest,
        viewer: DiagViewer,
        wait: Duration,
    ) -> Result<DiagProgressEvent, ApiError> {
        let event = tokio::time::timeout(wait, self.transfer(source, &req, viewer))
            .await
            .unwrap_or_else(|_| Ok(failed(&req.task_id, "throughput diagnostic timed out")))?;
        self.publish_measurement(source, viewer, &event).await;
        Ok(event)
    }

    async fn transfer(
        &self,
        source: Uuid,
        req: &DiagThroughputRequest,
        viewer: DiagViewer,
    ) -> Result<DiagProgressEvent, ApiError> {
        let failure = |reason| Ok(failed(&req.task_id, reason));
        let (nodes, hops) = if req.rule_id.is_empty() {
            let Ok(target) = req.target_node_id.parse::<Uuid>() else {
                return failure(MISMATCH);
            };
            if target == source || target.is_nil() {
                return failure(MISMATCH);
            }
            (vec![source, target], Vec::new())
        } else {
            let Some(path) = self.diagnostic_path(source, &req.rule_id) else {
                return failure(MISMATCH);
            };
            (path.nodes, path.hops)
        };
        let Some(_reservation) = self.measurements.reserve(nodes.clone()) else {
            return failure(BUSY);
        };
        let endpoints = match futures_util::future::try_join_all(
            nodes.iter().map(|id| Endpoint::load(self, *id)),
        )
        .await
        {
            Ok(endpoints) => endpoints,
            Err(reason) => return failure(reason),
        };
        let current = || endpoints.iter().all(|(e, _)| e.current(self));
        if !current() {
            return failure(CHANGED);
        }
        let Some((start, prepares)) = self.commands(&endpoints, &hops, req) else {
            return failure(MISMATCH);
        };
        let readiness = futures_util::future::try_join_all(
            endpoints
                .iter()
                .skip(1)
                .zip(prepares)
                .map(|((endpoint, _), permit)| endpoint.prepare(self, permit)),
        )
        .await?;
        if let Some(reason) = readiness.into_iter().flatten().next() {
            return failure(reason);
        }
        if !current() {
            return failure(CHANGED);
        }
        let mut progress = endpoints[0].0.dispatch(self, start, None)?;
        while let Some(Payload::DiagProgressEvent(mut event)) = progress.next().await {
            if !current() || event.task_id != req.task_id {
                return failure(CHANGED);
            }
            if !event.completed {
                event.segments.clear();
                self.publish_measurement(source, viewer, &event).await;
                continue;
            }
            if event.stage_state == DiagStage::Completed as i32
                && event.error.is_none()
                && event.throughput_mbps.is_finite()
                && event.throughput_mbps > 0.0
                && (1..=req.max_bytes).contains(&event.bytes_transferred)
                && event.packets_received <= event.packets_sent
                && (0.0..=100.0).contains(&event.packet_loss_pct)
                && event.jitter_ms.is_finite()
                && event.jitter_ms >= 0.0
            {
                event.segments = nodes
                    .windows(2)
                    .enumerate()
                    .map(|(index, edge)| relvo_proto::v1::DiagSegmentResult {
                        hop_index: u32::try_from(index).unwrap_or_default(),
                        from_node_id: edge[0].to_string(),
                        to_label: edge[1].to_string(),
                        reachable: true,
                        ..Default::default()
                    })
                    .collect();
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
        failure("invalid or missing diagnostic reply")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::{
        stage::{CAPABILITY, Stage},
        v1::{
            HopSpec, NodeOrigin, Protocol, RouteLifecycleState, RuleSpec, TargetSpec,
            TunnelAssignment, TunnelRole,
        },
    };

    #[test]
    fn reservations_block_either_role_until_released() {
        let active = Reservations::default();
        let [a, b, c, d] = std::array::from_fn(|_| Uuid::new_v4());
        let measurement = active.reserve([a, b]).unwrap();
        assert!(active.reserve([b, a]).is_none());
        assert!(active.reserve([a, c]).is_none());
        assert!(active.reserve([d, b]).is_none());
        assert!(active.reserve([c, d]).is_some());
        drop(measurement);
        assert!(active.reserve([b, c]).is_some());
    }

    #[test]
    fn adjacent_relay_permit_uses_local_indexes_and_matches_the_whole_edge() {
        let [ingress, from, to, exit, rule_id] = std::array::from_fn(|_| Uuid::new_v4());
        let via = "192.0.2.9:7443";
        let view = |previous: Uuid, id: Uuid, next: Uuid, version: u64, stage: Stage| {
            let hop = |node_id: Uuid, hop_index| HopSpec {
                node_id: node_id.to_string(),
                hop_index,
                scheme: "tls".to_owned(),
                origin: NodeOrigin::Local.into(),
                endpoint: format!("{node_id}.example:443"),
                via_endpoint: via.into(),
                ..Default::default()
            };
            let spec = RuleSpec {
                rule_id: rule_id.to_string(),
                version,
                protocol: Protocol::Tcp.into(),
                lifecycle_state: RouteLifecycleState::Active.into(),
                tunnel_direction: TunnelDirection::Forward.into(),
                tunnel_assignment: Some(TunnelAssignment {
                    role: TunnelRole::Relay.into(),
                    recipient_node_id: id.to_string(),
                    hop_index: Some(0),
                    predecessor_node_ids: vec![previous.to_string()],
                }),
                hops: vec![hop(id, 0), hop(next, 1)],
                targets: vec![TargetSpec {
                    host: "target.example".into(),
                    port: 443,
                    ..Default::default()
                }],
                pro_extensions: [(CAPABILITY.to_owned(), stage.encode())].into(),
                ..Default::default()
            };
            NodeSnapshot::new("fixture", version, vec![spec], vec![])
        };
        let stage = Stage {
            plan: [5; 16],
            remaining: 1,
        };
        let src = view(
            ingress,
            from,
            to,
            11,
            Stage {
                remaining: 2,
                ..stage
            },
        );
        let mut dst = view(from, to, exit, 14, stage);
        let request = DiagThroughputRequest {
            scheme: "tls".to_owned(),
            endpoint: format!("{to}.example:443"),
            target_node_id: to.to_string(),
            streams: 4,
            protocol: "tcp".into(),
            max_bytes: relvo_proto::diag::DEFAULT_PAYLOAD_BYTES,
            duration_secs: 1,
            ..Default::default()
        };
        let (permit, version, idx) =
            select_edge(None, from, &src, &dst, &request).expect("adjacent relays");
        assert_eq!(
            (permit.rule_version, permit.hop_index, version, idx),
            (14, 0, 11, 1)
        );
        for invalid in [
            view(ingress, to, exit, 14, stage),
            view(
                from,
                to,
                exit,
                14,
                Stage {
                    plan: [9; 16],
                    ..stage
                },
            ),
            view(
                from,
                to,
                exit,
                14,
                Stage {
                    remaining: 2,
                    ..stage
                },
            ),
        ] {
            assert!(select_edge(None, from, &src, &invalid, &request).is_none());
        }
        dst.rules[0].hops[0].via_endpoint.clear();
        assert!(select_edge(None, from, &src, &dst, &request).is_none());
    }
}
