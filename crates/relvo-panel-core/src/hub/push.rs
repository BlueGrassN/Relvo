//! Outbound snapshot/delta construction against the last-sent
//! baseline, plus CRL/endpoints broadcast and quota-hint sends.
//! The event-bus pump (debounce + quota projection) lives in
//! `pump.rs`.
//!
//! Agent invariants honored here (ground truth
//! `relvo-agent/src/snapshot/state.rs`):
//! - a delta is accepted only when `target == base + 1` — any
//!   other jump (or same-version content change) sends a full
//!   snapshot instead;
//! - after a delta the agent echoes the delta-kind hash; the
//!   baseline tracks that expected hash (see `SentBaseline`).

use std::collections::{HashMap, HashSet};

use relvo_proto::Message;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    EndpointsUpdate, FullSnapshot, QuotaBudgetHint, RuleDeltaOp, SignedDeltaBatch,
};
use uuid::Uuid;

use super::Hub;
use super::SentBaseline;
use super::make_envelope;
use super::seams::{NodeSnapshot, now_unix};
use super::signer;
use crate::error::ApiError;

/// Diff baseline -> current into delta ops (upserts for new/changed
/// rules & egress policies, deletes for vanished ones), sorted by
/// `rule_id` for determinism. Change detection is canonical-byte
/// equality (§4.1.6), so map ordering noise never emits phantom ops.
#[must_use]
pub fn diff_ops(baseline: &NodeSnapshot, current: &NodeSnapshot) -> Vec<RuleDeltaOp> {
    use relvo_proto::v1::rule_delta_op::Op;
    let mut ops = Vec::new();
    // After version alignment almost every row is identical. Compare the
    // complete messages first (including maps and optional fields), then
    // canonicalize only unequal pairs to preserve wire-level equality.
    let base_rules: HashMap<&str, _> = baseline
        .rules
        .iter()
        .map(|r| (r.rule_id.as_str(), r))
        .collect();
    let mut seen_rules = HashSet::with_capacity(current.rules.len());
    for rule in &current.rules {
        seen_rules.insert(rule.rule_id.as_str());
        let changed = base_rules.get(rule.rule_id.as_str()).is_none_or(|base| {
            *base != rule && signer::canonical_rule(base) != signer::canonical_rule(rule)
        });
        if changed {
            ops.push(RuleDeltaOp {
                op: Some(Op::Rule(rule.clone())),
            });
        }
    }
    for id in base_rules.keys() {
        if !seen_rules.contains(id) {
            ops.push(RuleDeltaOp {
                op: Some(Op::DeleteRule((*id).to_owned())),
            });
        }
    }
    let base_egress: HashMap<&str, _> = baseline
        .egress_policies
        .iter()
        .map(|e| (e.rule_id.as_str(), e))
        .collect();
    let mut seen_egress = HashSet::with_capacity(current.egress_policies.len());
    for egress in &current.egress_policies {
        seen_egress.insert(egress.rule_id.as_str());
        let changed = base_egress.get(egress.rule_id.as_str()).is_none_or(|base| {
            *base != egress && signer::canonical_egress(base) != signer::canonical_egress(egress)
        });
        if changed {
            ops.push(RuleDeltaOp {
                op: Some(Op::EgressPolicy(egress.clone())),
            });
        }
    }
    for id in base_egress.keys() {
        if !seen_egress.contains(id) {
            ops.push(RuleDeltaOp {
                op: Some(Op::DeleteEgress((*id).to_owned())),
            });
        }
    }
    // Stable sorting keeps rule changes before egress changes for the same ID.
    ops.sort_by(|a, b| a.rule_id().cmp(&b.rule_id()));
    ops
}

/// Signed full-snapshot payload for `snap`.
#[must_use]
pub fn full_payload(hub: &Hub, snap: &NodeSnapshot) -> Payload {
    let mut full = FullSnapshot {
        cluster_epoch: hub.cluster_epoch.clone(),
        config_version: snap.config_version,
        required_extensions: NodeSnapshot::extensions_for(&snap.rules),
        rules: snap.rules.clone(),
        egress_policies: snap.egress_policies.clone(),
        ..Default::default()
    };
    signer::sign_full(hub.signer.as_ref(), &mut full, now_unix());
    Payload::FullSnapshot(full)
}

/// Signed delta payload from `baseline` to `snap`. Callers must
/// guarantee `snap.config_version == baseline.config_version + 1`
/// (agent `apply_delta` invariant); see `push_snapshot_to`.
#[must_use]
pub fn delta_payload(hub: &Hub, baseline: &NodeSnapshot, snap: &NodeSnapshot) -> Payload {
    sign_ops(hub, baseline, snap, diff_ops(baseline, snap), false)
}

fn sign_ops(
    hub: &Hub,
    baseline: &NodeSnapshot,
    snap: &NodeSnapshot,
    ops: Vec<RuleDeltaOp>,
    advance_row_versions: bool,
) -> Payload {
    let mut batch = SignedDeltaBatch {
        cluster_epoch: hub.cluster_epoch.clone(),
        base_version: baseline.config_version,
        target_version: snap.config_version,
        required_extensions: NodeSnapshot::extensions_for(baseline.rules.iter().chain(&snap.rules)),
        ops,
        advance_row_versions,
        ..Default::default()
    };
    signer::sign_delta(hub.signer.as_ref(), &mut batch, now_unix());
    Payload::SignedDeltaBatch(batch)
}

/// Choose the same signed checkpoint on both live pushes and resume.
/// Replacing a non-empty base when a delta approaches the size of a full
/// view avoids storing an entire copy of the view on every WAL append.
pub(super) fn update_payload(hub: &Hub, mut base: NodeSnapshot, snap: &NodeSnapshot) -> Payload {
    if base.config_version.checked_add(1) != Some(snap.config_version)
        || !same_tunnel_roles(&base, snap)
        || snap.config_version.is_multiple_of(128)
    {
        return full_payload(hub, snap);
    }
    if base.rules.is_empty() && base.egress_policies.is_empty() {
        return delta_payload(hub, &base, snap);
    }
    // Compare a private copy at the incoming generation. All other fields,
    // including credentials, guards and opaque extensions, stay in the diff.
    let all_stamped = |view: &NodeSnapshot| {
        view.rules.iter().all(|r| r.version == view.config_version)
            && view
                .egress_policies
                .iter()
                .all(|p| p.version == view.config_version)
    };
    let advance = all_stamped(&base) && all_stamped(snap);
    if advance {
        for r in &mut base.rules {
            r.version = snap.config_version;
        }
        for p in &mut base.egress_policies {
            p.version = snap.config_version;
        }
    }
    let ops = diff_ops(&base, snap);
    if ops.is_empty() {
        return full_payload(hub, snap);
    }
    let full_bytes = snap.rules.iter().map(Message::encoded_len).sum::<usize>()
        + snap
            .egress_policies
            .iter()
            .map(Message::encoded_len)
            .sum::<usize>();
    let delta_bytes = ops.iter().map(Message::encoded_len).sum::<usize>();
    // Even a one-rule installation benefits from cheap append-only target
    // changes. Bound the exception to 8 MiB between periodic checkpoints.
    let small_edit = ops.len() == 1
        && delta_bytes <= 64 * 1024
        && matches!(&ops[0].op, Some(relvo_proto::v1::rule_delta_op::Op::Rule(r))
            if r.tunnel_assignment.is_none());
    if !small_edit && delta_bytes >= full_bytes - full_bytes / 5 {
        return full_payload(hub, snap);
    }
    sign_ops(hub, &base, snap, ops, advance)
}

/// A recipient/role/predecessor change or a transition to/from a tunnel
/// forces full replacement, never a patch over a peer's old authority.
pub(crate) fn same_tunnel_roles(a: &NodeSnapshot, b: &NodeSnapshot) -> bool {
    fn assigned(
        s: &NodeSnapshot,
    ) -> impl Iterator<Item = (&str, i32, &relvo_proto::v1::TunnelAssignment)> {
        s.rules.iter().filter_map(|r| {
            Some((
                r.rule_id.as_str(),
                r.protocol,
                r.tunnel_assignment.as_ref()?,
            ))
        })
    }
    assigned(a).eq(assigned(b))
}

impl Hub {
    fn note_route_index(&self, node_id: Uuid, snap: &NodeSnapshot) {
        let mut route_ids: Vec<Uuid> = Vec::new();
        for rule in &snap.rules {
            if let Ok(id) = Uuid::parse_str(&rule.rule_id) {
                route_ids.push(id);
            }
        }
        for egress in &snap.egress_policies {
            if let Ok(id) = Uuid::parse_str(&egress.rule_id) {
                route_ids.push(id);
            }
        }
        for route_id in route_ids {
            let mut nodes = self.route_nodes.entry(route_id).or_default();
            if !nodes.contains(&node_id) {
                nodes.push(node_id);
            }
        }
    }

    /// Baseline after a full snapshot: agent echoes the full hash.
    pub(crate) fn note_sent_full(&self, node_id: Uuid, snap: &NodeSnapshot) {
        self.prune_stages(node_id, snap);
        // Both ACK recovery and agent-requested checkpoints can replay the
        // current generation. Neither proves outstanding writes committed.
        if let Some(mut sent) = self.sent.get_mut(&node_id)
            && sent.snapshot.full_hash == snap.full_hash
            && sent.snapshot.config_version == snap.config_version
        {
            sent.confirmed &= sent.expected_hash == snap.full_hash;
            sent.expected_hash = snap.full_hash;
            return;
        }
        self.sent.insert(
            node_id,
            SentBaseline {
                snapshot: snap.clone(),
                expected_hash: snap.full_hash,
                confirmed: false,
                retry_status: HashSet::new(),
            },
        );
        self.note_route_index(node_id, snap);
    }

    /// The agent echoes the last wire hash, including after panel recovery.
    pub(super) fn note_sent_wire(
        &self,
        node_id: Uuid,
        snap: &NodeSnapshot,
        wire: [u8; 32],
        confirmed: bool,
    ) {
        self.prune_stages(node_id, snap);
        self.sent.insert(
            node_id,
            SentBaseline {
                snapshot: snap.clone(),
                expected_hash: wire,
                confirmed,
                retry_status: HashSet::new(),
            },
        );
        self.note_route_index(node_id, snap);
    }

    /// Push the node's current snapshot: delta only on an exact
    /// +1 version step from the tracked baseline, full otherwise.
    /// No-op when baseline content already equals current.
    pub async fn push_snapshot_to(&self, node_id: Uuid) -> Result<(), ApiError> {
        self.push_if_needed(node_id, None).await
    }

    async fn push_if_needed(&self, node_id: Uuid, creation: Option<Uuid>) -> Result<(), ApiError> {
        let lock = self.push_lock(node_id);
        let _guard = lock.lock().await;
        let Some(slot) = self.slot(node_id) else {
            return Err(ApiError::not_found("agent node not connected"));
        };
        if slot.resumed.get().is_none() {
            // Resume will send the current state. In particular, never
            // re-use the previous connection's negotiated capability.
            return Ok(());
        }
        // An immediate push may have queued this exact listener while
        // debounce waited on this lock. Status persistence needs it next.
        if creation.is_some_and(|id| self.queued_creation(node_id, id, &slot)) {
            return Ok(());
        }
        let snap = self.snapshot_for_slot(node_id, &slot).await?;
        let baseline = self.sent.get(&node_id).map(|v| v.snapshot.clone());
        let payload = match baseline {
            Some(base)
                if base.full_hash == snap.full_hash
                    && base.config_version == snap.config_version =>
            {
                return Ok(());
            }
            Some(base) => update_payload(self, base, &snap),
            None => full_payload(self, &snap),
        };
        // The per-node lock serializes open/replace, resume and push.
        // Also queue to the captured channel rather than resolving it again.
        if !super::handlers::queue(
            self,
            Some(node_id),
            &slot.tx,
            make_envelope(payload.clone(), "", ""),
        ) {
            return Err(ApiError::internal("could not queue negotiated snapshot"));
        }
        match &payload {
            Payload::SignedDeltaBatch(batch) => {
                let delta_hash: [u8; 32] = batch
                    .snapshot_hash
                    .as_slice()
                    .try_into()
                    .unwrap_or(snap.full_hash);
                self.note_sent_wire(node_id, &snap, delta_hash, false);
            }
            _ => self.note_sent_full(node_id, &snap),
        }
        Ok(())
    }

    /// Push current snapshots to the given nodes (skips nodes that
    /// are not connected).
    pub async fn notify_routes_changed(&self, nodes: &[Uuid]) {
        self.notify_dirty(nodes, None).await;
    }

    pub(super) async fn notify_dirty(&self, nodes: &[Uuid], creation: Option<Uuid>) {
        for node_id in nodes {
            if !self.is_connected(*node_id) {
                continue;
            }
            if let Err(err) = self.push_if_needed(*node_id, creation).await {
                tracing::warn!(node_id = %node_id, error = %err, "hub route push failed");
            }
        }
    }

    /// Broadcast the current signed CRL to every connected agent.
    /// Returns `(delivered, connected)`: how many connected agents
    /// the update was queued to, out of how many were connected
    /// when the broadcast started. Callers reporting delivery
    /// (e.g. the cert-revoke `pushed` flag) must not claim success
    /// on a partial or empty broadcast.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "uniform async push API; sends are sync try_send"
    )]
    pub async fn notify_crl_changed(&self) -> Result<(usize, usize), ApiError> {
        let (_, update) = self.crl.current()?;
        let payload = Payload::CrlUpdate(update);
        let connected = self.connected_nodes();
        let mut delivered = 0_usize;
        for node_id in &connected {
            match self.send_to_node(*node_id, payload.clone()) {
                Ok(_) => delivered += 1,
                Err(err) => {
                    tracing::warn!(node_id = %node_id, error = %err, "hub CRL push failed");
                }
            }
        }
        Ok((delivered, connected.len()))
    }

    /// Broadcast a freshly signed `EndpointsUpdate` (§4.1.8) to
    /// every connected agent. `epoch` is the hub-local
    /// monotonic counter.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "uniform async push API; sends are sync try_send"
    )]
    pub async fn notify_endpoints_changed(
        &self,
        endpoints: Vec<String>,
        pins: Vec<String>,
    ) -> Result<(), ApiError> {
        let mut update = EndpointsUpdate {
            agent_endpoints: endpoints,
            panel_spki_pins: pins,
            // Fallible issuance: a wired epoch store that fails
            // to persist aborts the broadcast (loud Err) instead
            // of emitting an epoch agents may already have moved
            // past after a restart.
            epoch: self.try_next_endpoints_epoch()?,
            cluster_epoch: self.cluster_epoch.clone(),
            ..Default::default()
        };
        signer::sign_endpoints(self.signer.as_ref(), &mut update, now_unix());
        let payload = Payload::EndpointsUpdate(update);
        for node_id in self.connected_nodes() {
            if let Err(err) = self.send_to_node(node_id, payload.clone()) {
                tracing::warn!(node_id = %node_id, error = %err, "hub endpoints push failed");
            }
        }
        Ok(())
    }

    /// Send a quota hint to the given nodes (connected ones only).
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "uniform async push API; sends are sync try_send"
    )]
    pub async fn send_quota_hint(
        &self,
        hint: QuotaBudgetHint,
        nodes: &[Uuid],
    ) -> Result<(), ApiError> {
        let payload = Payload::QuotaBudgetHint(hint);
        for node_id in nodes {
            if !self.is_connected(*node_id) {
                continue;
            }
            if let Err(err) = self.send_to_node(*node_id, payload.clone()) {
                tracing::warn!(node_id = %node_id, error = %err, "hub quota hint push failed");
            }
        }
        Ok(())
    }
}
