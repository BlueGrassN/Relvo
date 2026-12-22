//! Track receiver readiness per authenticated session. Only the currently
//! queued plan can be acknowledged. Durable reports from a previous socket
//! never authorise activation after a restart or a reconnect.

use std::{collections::HashMap, sync::RwLock};

use relvo_proto::stage::{CAPABILITY, Stage};
use relvo_proto::v1::{RouteLifecycleState, RuleSpec, TunnelRole};
use uuid::Uuid;

use super::{Hub, NodeSnapshot, RouteStatusUpsert};

#[derive(Default)]
pub(super) struct Prepared {
    receivers: RwLock<HashMap<Uuid, Receiver>>,
    expected: RwLock<Expected>,
}

/// Index the actual signed view once, rather than scanning every rule
/// for each acknowledgement of a large batch. Receivers have no user port.
#[derive(Default)]
struct Expected {
    version: u64,
    ports: HashMap<Uuid, ExpectedReport>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ExpectedReport {
    Active(u32),
    Inactive,
    Other,
}

impl ExpectedReport {
    pub(super) fn for_rule(rule: &RuleSpec) -> Self {
        use RouteLifecycleState as Lifecycle;
        match Lifecycle::try_from(rule.lifecycle_state) {
            Ok(Lifecycle::Active) => {
                let receiver = rule.tunnel_assignment.as_ref().is_some_and(|a| {
                    matches!(
                        TunnelRole::try_from(a.role),
                        Ok(TunnelRole::Relay | TunnelRole::Egress)
                    )
                });
                Self::Active(if receiver { 0 } else { rule.listen_port_start })
            }
            Ok(
                Lifecycle::Paused
                | Lifecycle::SuspendedQuota
                | Lifecycle::SuspendedExpired
                | Lifecycle::SuspendedExtension,
            ) => Self::Inactive,
            _ => Self::Other,
        }
    }
}

struct Receiver {
    stage: Stage,
    ready: bool,
}

fn receiver(spec: &RuleSpec) -> Option<(Uuid, Stage)> {
    let tag = spec.pro_extensions.get(CAPABILITY)?;
    let role = TunnelRole::try_from(spec.tunnel_assignment.as_ref()?.role).ok()?;
    if !matches!(role, TunnelRole::Relay | TunnelRole::Egress)
        || spec.lifecycle_state != i32::from(RouteLifecycleState::Active)
    {
        return None;
    }
    Some((spec.rule_id.parse().ok()?, Stage::parse(tag).ok()?))
}

impl Prepared {
    fn update(&self, snapshot: &NodeSnapshot) {
        let ports = snapshot
            .rules
            .iter()
            .filter_map(|rule| {
                let id = rule.rule_id.parse().ok()?;
                Some((id, ExpectedReport::for_rule(rule)))
            })
            .collect();
        *self
            .expected
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Expected {
            version: snapshot.config_version,
            ports,
        };
        let mut map = self
            .receivers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *map = snapshot
            .rules
            .iter()
            .filter_map(receiver)
            .map(|(id, stage)| {
                let ready = map
                    .get(&id)
                    .is_some_and(|previous| previous.ready && previous.stage == stage);
                (id, Receiver { stage, ready })
            })
            .collect();
    }

    /// Return an immediate result for reports that must never reach storage.
    /// The caller holds the session push lock through the subsequent write.
    pub(super) fn reject(&self, row: &RouteStatusUpsert) -> Option<super::seams::StatusResult> {
        use super::seams::StatusResult;
        let Ok(view) = self.expected.read() else {
            return Some(StatusResult::Unbound);
        };
        let Ok(version) = u64::try_from(row.applied_version) else {
            return Some(StatusResult::Unbound);
        };
        if version < view.version {
            return Some(StatusResult::Superseded);
        }
        if version != view.version {
            return Some(StatusResult::Unbound);
        }
        let Some(port) = view.ports.get(&row.route_id) else {
            return Some(StatusResult::Unbound);
        };
        let reported = row.actual_listen_port.map_or(0, |p| u32::from(p.get()));
        let invalid = (matches!(row.state.as_str(), "synced" | "bound")
            && (*port != ExpectedReport::Active(reported) || !row.last_error.is_empty()))
            || (row.inactive() && *port != ExpectedReport::Inactive);
        invalid.then_some(StatusResult::Unbound)
    }

    pub(super) fn report(&self, snapshot: &NodeSnapshot, row: &RouteStatusUpsert) -> bool {
        if u64::try_from(row.applied_version) != Ok(snapshot.config_version) {
            return false;
        }
        let Ok(mut map) = self.receivers.write() else {
            return false;
        };
        let Some(receiver) = map.get_mut(&row.route_id) else {
            return false;
        };
        // Intermediate progress must never unlock an upstream stage or take
        // down a still-valid downstream instance on a same-generation resend.
        if matches!(row.state.as_str(), "received" | "bound") {
            return false;
        }
        let ready = row.state == "synced" && row.last_error.is_empty();
        let changed = receiver.ready != ready;
        receiver.ready = ready;
        changed
    }

    fn has(&self, rule: Uuid, stage: Stage) -> bool {
        self.receivers
            .read()
            .is_ok_and(|map| map.get(&rule).is_some_and(|r| r.ready && r.stage == stage))
    }
}

impl Hub {
    /// Recompute readiness after a receiver disconnects. Coalesce the
    /// entire slot into one notification, regardless of its rule count.
    pub(super) fn invalidate_stages(&self, slot: &super::Slot) {
        let was_ready = slot
            .prepared
            .receivers
            .read()
            .is_ok_and(|map| map.values().any(|r| r.ready));
        if !was_ready {
            return;
        }
        let bus = self.event_bus.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let event = crate::traits::PanelEvent {
                    event_id: Uuid::new_v4(),
                    event_type: "config.views_changed".into(),
                    actor_id: None,
                    payload: serde_json::json!({}),
                    occurred_at_unix: super::now_unix(),
                };
                if let Err(error) = bus.publish(event).await {
                    tracing::warn!(%error, "could not notify receiver disconnect");
                }
            });
        }
    }

    pub(super) fn prune_stages(&self, node: Uuid, snapshot: &NodeSnapshot) {
        if let Some(slot) = self.slot(node) {
            slot.prepared.update(snapshot);
        }
    }

    pub(super) fn prepared(&self, node: Uuid, rule: Uuid, stage: Stage) -> bool {
        self.slot(node).is_some_and(|slot| {
            !slot.tx.is_closed() && slot.resumed.get().is_some() && slot.prepared.has(rule, stage)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::v1::TunnelAssignment;

    #[test]
    fn live_rate_update_keeps_receiver_but_rejects_stale_and_disconnected_receipts() {
        use relvo_proto::v1::RateLimitSpec;
        let id = Uuid::new_v4();
        let node = Uuid::new_v4();
        let stage = Stage {
            plan: [8; 16],
            remaining: 0,
        };
        let snapshot = |version: u64| {
            NodeSnapshot::new(
                "cluster",
                version,
                vec![RuleSpec {
                    version,
                    rule_id: id.to_string(),
                    lifecycle_state: RouteLifecycleState::Active.into(),
                    tunnel_assignment: Some(TunnelAssignment {
                        role: TunnelRole::Egress.into(),
                        recipient_node_id: node.to_string(),
                        ..Default::default()
                    }),
                    rate_limit: Some(RateLimitSpec {
                        upload_bytes_per_sec: version * 1024,
                        ..Default::default()
                    }),
                    pro_extensions: [(CAPABILITY.to_owned(), stage.encode())].into(),
                    ..Default::default()
                }],
                vec![],
            )
        };
        let receipt = |version, state: &str| RouteStatusUpsert {
            route_id: id,
            node_id: node,
            applied_version: version,
            actual_listen_port: None,
            state: state.to_owned(),
            last_error: String::new(),
        };
        let prior = Prepared::default();
        let before = snapshot(2);
        let after = snapshot(3);
        prior.update(&before);
        assert!(prior.report(&before, &receipt(2, "synced")));
        prior.update(&after);
        assert!(prior.has(id, stage));
        let late_failure = receipt(2, "failed");
        assert!(prior.reject(&late_failure).is_some());
        assert!(!prior.report(&after, &late_failure));
        assert!(!prior.report(&after, &receipt(3, "received")));
        assert!(prior.has(id, stage));
        let reconnected = Prepared::default();
        reconnected.update(&after);
        assert!(prior.report(&after, &receipt(3, "failed")));
        assert!(prior.report(&after, &receipt(3, "synced")));
        assert!(!reconnected.has(id, stage));
        assert!(!reconnected.report(&after, &receipt(2, "synced")));
        assert!(reconnected.report(&after, &receipt(3, "synced")));
        assert!(reconnected.report(&after, &receipt(3, "failed")));
        assert!(!reconnected.has(id, stage));
    }

    #[test]
    fn only_matching_current_reports_can_release_a_receiver() {
        let route_id = Uuid::new_v4();
        let node_id = Uuid::new_v4();
        let stage = Stage {
            plan: [6; 16],
            remaining: 1,
        };
        let snapshot = |version, edge: Stage| {
            NodeSnapshot::new(
                "test",
                version,
                vec![RuleSpec {
                    version,
                    rule_id: route_id.to_string(),
                    lifecycle_state: RouteLifecycleState::Active.into(),
                    tunnel_assignment: Some(TunnelAssignment {
                        role: TunnelRole::Relay.into(),
                        recipient_node_id: node_id.to_string(),
                        ..Default::default()
                    }),
                    pro_extensions: [(CAPABILITY.to_owned(), edge.encode())].into(),
                    ..Default::default()
                }],
                vec![],
            )
        };
        let slots = Prepared::default();
        let first = snapshot(7, stage);
        slots.update(&first);
        let mut report = RouteStatusUpsert {
            route_id,
            node_id,
            state: "synced".into(),
            last_error: String::new(),
            applied_version: 6,
            actual_listen_port: None,
        };
        assert!(matches!(
            slots.reject(&report),
            Some(super::super::seams::StatusResult::Superseded)
        ));
        assert!(!slots.report(&first, &report));
        assert!(!slots.has(route_id, stage));
        report.applied_version = 7;
        assert!(slots.reject(&report).is_none());
        report.actual_listen_port = std::num::NonZeroU16::new(9000);
        assert!(slots.reject(&report).is_some());
        report.actual_listen_port = None;
        report.route_id = Uuid::new_v4();
        assert!(slots.reject(&report).is_some());
        report.route_id = route_id;
        assert!(slots.report(&first, &report));
        assert!(!slots.report(&first, &report));
        assert!(slots.has(route_id, stage));
        assert!(!slots.has(
            route_id,
            Stage {
                remaining: 0,
                ..stage
            }
        ));
        assert!(!slots.has(Uuid::new_v4(), stage));
        let other_change = snapshot(8, stage);
        slots.update(&other_change);
        assert!(slots.has(route_id, stage));
        let replacement = Prepared::default();
        replacement.update(&other_change);
        assert!(!replacement.has(route_id, stage));
        let next = Stage {
            plan: [9; 16],
            ..stage
        };
        let changed = snapshot(9, next);
        slots.update(&changed);
        assert!(!slots.has(route_id, stage));
        assert!(!slots.has(route_id, next));
        assert!(!slots.report(&changed, &report));
        report.applied_version = 9;
        assert!(slots.report(&changed, &report));
        report.state = "failed".into();
        assert!(slots.report(&changed, &report));
        assert!(!slots.has(route_id, next));
        report.state = "synced".into();
        assert!(slots.report(&changed, &report));
        slots.update(&NodeSnapshot::new("test", 10, vec![], vec![]));
        assert!(!slots.has(route_id, next));
    }
}
