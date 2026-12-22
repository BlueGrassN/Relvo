//! Short-lived bind confirmations. They live only on the hub that dispatched
//! the signed view and are never satisfied from persisted status rows.
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, Weak};

use relvo_proto::stage::Stage;
use relvo_proto::v1::{RouteLifecycleState, RouteNodeStatusReport, SyncState, TunnelRole};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::super::{Hub, SentBaseline, Slot};
use crate::error::ApiError;
use crate::services::quota::conflict;
use crate::state::HubSender;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PortOutcome {
    Applied,
    AddrInUse,
    Rejected,
}

struct Expected {
    slot: Weak<Slot>,
    version: u64,
    reported: bool,
    awaiting_push: bool,
}

struct Attempt {
    port: u16,
    nodes: BTreeMap<Uuid, Expected>,
    tx: mpsc::Sender<(Uuid, u64, PortOutcome)>,
}

#[derive(Clone, Default)]
pub(super) struct PortWaiters(Arc<Mutex<HashMap<Uuid, Attempt>>>);

impl PortWaiters {
    fn waiting_on(&self, node: Uuid, rule: Uuid, slot: &Arc<Slot>) -> Option<(u64, u32)> {
        let live = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let attempt = live.get(&rule)?;
        let expected = attempt.nodes.get(&node)?;
        (expected.awaiting_push
            && !expected.reported
            && expected.slot.ptr_eq(&Arc::downgrade(slot)))
        .then_some((expected.version, u32::from(attempt.port)))
    }
}

fn queued_direct(sent: &SentBaseline, rule: Uuid, version: u64, port: u32) -> bool {
    if !sent.retry_status.is_empty() || sent.snapshot.config_version != version {
        return false;
    }
    let id = rule.to_string();
    sent.snapshot.rules.iter().any(|r| {
        r.rule_id == id
            && r.version == version
            && r.listen_port_start == port
            && r.listen_port_end == port
            && r.lifecycle_state == i32::from(RouteLifecycleState::Active)
            && r.hops.is_empty()
            && r.tunnel_assignment.is_none()
    })
}

/// Dropping this handle, including on cancellation or timeout, removes every
/// node in the attempt synchronously. No background sweeper is required.
pub struct PortWait {
    waiters: PortWaiters,
    rule: Uuid,
    rx: mpsc::Receiver<(Uuid, u64, PortOutcome)>,
}

impl Drop for PortWait {
    fn drop(&mut self) {
        self.waiters
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.rule);
    }
}

impl PortWait {
    pub(crate) async fn result(
        mut self,
        rule: Uuid,
        port: u16,
        versions: &mut BTreeMap<Uuid, u64>,
    ) -> PortOutcome {
        let matching = self
            .waiters
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&self.rule)
            .is_some_and(|attempt| {
                self.rule == rule
                    && attempt.port == port
                    && !versions.is_empty()
                    && attempt.nodes.len() == versions.len()
                    && attempt
                        .nodes
                        .iter()
                        .all(|(node, expected)| versions.get(node) == Some(&expected.version))
            });
        if !matching {
            return PortOutcome::Rejected;
        }
        let mut result = PortOutcome::Applied;
        let mut confirmed = BTreeMap::new();
        // Each node supplies one persisted terminal outcome. The transaction
        // following this wait will recheck *these* exact sent generations.
        for _ in 0..versions.len() {
            let Some((node, version, outcome)) = self.rx.recv().await else {
                return PortOutcome::Rejected;
            };
            if !versions.contains_key(&node) || confirmed.insert(node, version).is_some() {
                return PortOutcome::Rejected;
            }
            match outcome {
                PortOutcome::Applied => {}
                PortOutcome::AddrInUse => result = PortOutcome::AddrInUse,
                PortOutcome::Rejected => return PortOutcome::Rejected,
            }
        }
        *versions = confirmed;
        result
    }
}

impl Hub {
    /// Called under the push lock. This only coalesces a duplicate create
    /// hint. The authenticated status and its transaction remain mandatory.
    pub(in crate::hub) fn queued_creation(&self, node: Uuid, rule: Uuid, slot: &Arc<Slot>) -> bool {
        let Some((version, port)) = self.pending.port_waiters.waiting_on(node, rule, slot) else {
            return false;
        };
        self.sent
            .get(&node)
            .is_some_and(|sent| queued_direct(&sent, rule, version, port))
    }

    /// Called inside the mutation transaction, before any commit event could
    /// race an acknowledgement. The connection must already be authenticated.
    pub(crate) fn watch_port(
        &self,
        rule: Uuid,
        port: u16,
        versions: &BTreeMap<Uuid, u64>,
    ) -> Result<PortWait, ApiError> {
        if versions.is_empty() || versions.len() > self.pending.global_cap {
            return Err(conflict("no eligible ingress or too many ingress nodes"));
        }
        let mut nodes = BTreeMap::new();
        for (&node, &version) in versions {
            let slot = self
                .slot(node)
                .filter(|slot| slot.resumed.get().is_some())
                .ok_or_else(|| conflict("ingress node is not connected and ready"))?;
            nodes.insert(
                node,
                Expected {
                    slot: Arc::downgrade(&slot),
                    version,
                    reported: false,
                    awaiting_push: self
                        .sent
                        .get(&node)
                        .is_none_or(|sent| sent.snapshot.config_version < version),
                },
            );
        }
        let waiters = self.pending.port_waiters.clone();
        let mut live = waiters
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count: usize = live.values().map(|a| a.nodes.len()).sum();
        if live.contains_key(&rule)
            || count.saturating_add(nodes.len()) > self.pending.global_cap
            || nodes.keys().any(|node| {
                live.values().filter(|a| a.nodes.contains_key(node)).count()
                    >= self.pending.per_node_cap
            })
        {
            return Err(conflict(
                "port acknowledgement already pending or at capacity",
            ));
        }
        let (tx, rx) = mpsc::channel(nodes.len());
        live.insert(rule, Attempt { port, nodes, tx });
        drop(live);
        Ok(PortWait { waiters, rule, rx })
    }

    /// Capture evidence before the first asynchronous DB lookup. In
    /// particular, a speculative future status cannot wait for a concurrent
    /// commit to make its predicted version match.
    pub(crate) fn port_report(
        &self,
        node: Uuid,
        rule: Uuid,
        outbound: &HubSender,
        report: &RouteNodeStatusReport,
    ) -> Option<PortReport> {
        let slot = self.slot(node)?;
        if !slot.tx.same_channel(outbound)
            || report.node_id != node.to_string()
            || report.rule_id != rule.to_string()
        {
            return None;
        }
        let (port, initial, tx) = {
            let live = self
                .pending
                .port_waiters
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let attempt = live.get(&rule)?;
            let expected = attempt.nodes.get(&node)?;
            if expected.reported
                || report.version < expected.version
                || !Arc::ptr_eq(&slot, &expected.slot.upgrade()?)
            {
                return None;
            }
            (
                u32::from(attempt.port),
                expected.version,
                attempt.tx.clone(),
            )
        };
        let sent = self.sent.get(&node)?;
        if sent.snapshot.config_version != report.version
            || !sent.snapshot.rules.iter().any(|r| {
                r.rule_id == report.rule_id
                    && r.version == report.version
                    // A withheld ingress may be released only in a later
                    // signed generation after its downstreams are ready.
                    && (initial == report.version
                        || Stage::for_recipient(r, TunnelRole::Ingress).is_ok_and(|s|s.is_some()))
                    && r.listen_port_start == port
                    && r.listen_port_end == port
                    && r.lifecycle_state == i32::from(RouteLifecycleState::Active)
                    && r.tunnel_assignment.as_ref().is_none_or(|a| {
                        a.role == i32::from(TunnelRole::Ingress)
                            && a.recipient_node_id == report.node_id
                    })
            })
        {
            return None;
        }
        let outcome = match SyncState::try_from(report.sync_state) {
            Ok(SyncState::Received | SyncState::Bound | SyncState::Pending) => return None,
            Ok(SyncState::Applied)
                if report.actual_listen_port == port && report.error.is_none() =>
            {
                PortOutcome::Applied
            }
            Ok(SyncState::Failed)
                if report.actual_listen_port == 0
                    && report.error.as_ref().is_some_and(|e| {
                        e.code == "apply_failed"
                            && e.params.get("io_kind").is_some_and(|v| v == "AddrInUse")
                    }) =>
            {
                PortOutcome::AddrInUse
            }
            _ => PortOutcome::Rejected,
        };
        Some(PortReport {
            rule,
            node,
            version: report.version,
            tx,
            outcome,
        })
    }
}

pub(crate) struct PortReport {
    rule: Uuid,
    node: Uuid,
    version: u64,
    tx: mpsc::Sender<(Uuid, u64, PortOutcome)>,
    outcome: PortOutcome,
}

impl PortReport {
    pub(crate) fn deliver(self, hub: &Hub) {
        let slot = hub.slot(self.node);
        let mut live = hub
            .pending
            .port_waiters
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(attempt) = live.get_mut(&self.rule)
            && self.tx.same_channel(&attempt.tx)
            && let Some(expected) = attempt.nodes.get_mut(&self.node)
            && !expected.reported
            && slot.is_some_and(|current| expected.slot.ptr_eq(&Arc::downgrade(&current)))
        {
            expected.reported = true;
            if let Err(error) = self.tx.try_send((self.node, self.version, self.outcome)) {
                tracing::warn!(node=%self.node, rule=%self.rule, %error, "port confirmation delivery failed");
            }
        }
    }
}
