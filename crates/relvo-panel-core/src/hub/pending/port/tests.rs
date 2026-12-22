#![cfg(test)]

use super::*;
use crate::hub::{NodeSnapshot, stages::Prepared};
use relvo_proto::v1::{RuleSpec, TunnelAssignment};
use tokio::sync::watch;

fn session() -> Arc<Slot> {
    Arc::new(Slot {
        session_id: Uuid::new_v4(),
        prepared: Prepared::default(),
        tx: mpsc::channel(1).0,
        close: watch::channel(false).0,
        resumed: ().into(),
        crl_seed_pending: false.into(),
        udp_mux: false.into(),
        diag_session: None.into(),
        refresh_grants: false.into(),
    })
}

#[test]
fn pending_push_does_not_cross_connections_or_bind_attempts() {
    let waiters = PortWaiters::default();
    let (node, rule) = (Uuid::new_v4(), Uuid::new_v4());
    let slot = session();
    let arm = |reported, awaiting_push| {
        let expected = Expected {
            slot: Arc::downgrade(&slot),
            version: 42,
            reported,
            awaiting_push,
        };
        waiters.0.lock().unwrap().insert(
            rule,
            Attempt {
                port: 9200,
                nodes: BTreeMap::from([(node, expected)]),
                tx: mpsc::channel(1).0,
            },
        );
    };
    assert!(waiters.waiting_on(node, rule, &slot).is_none());
    arm(false, true);
    assert_eq!(waiters.waiting_on(node, rule, &slot), Some((42, 9200)));
    assert!(waiters.waiting_on(node, rule, &session()).is_none());
    assert!(waiters.waiting_on(node, Uuid::new_v4(), &slot).is_none());
    assert!(waiters.waiting_on(Uuid::new_v4(), rule, &slot).is_none());
    arm(true, true);
    assert!(waiters.waiting_on(node, rule, &slot).is_none());
    arm(false, false);
    assert!(waiters.waiting_on(node, rule, &slot).is_none());
}

#[test]
fn queued_creation_requires_the_exact_live_direct_listener() {
    let id = Uuid::new_v4();
    let rule = RuleSpec {
        rule_id: id.to_string(),
        version: 42,
        lifecycle_state: RouteLifecycleState::Active.into(),
        listen_port_start: 9200,
        listen_port_end: 9200,
        ..Default::default()
    };
    let mut sent = SentBaseline {
        snapshot: NodeSnapshot::new("cluster", 42, vec![rule], vec![]),
        expected_hash: [1; 32],
        confirmed: false,
        retry_status: std::collections::HashSet::new(),
    };
    assert!(queued_direct(&sent, id, 42, 9200));
    assert!(!queued_direct(&sent, Uuid::new_v4(), 42, 9200));
    assert!(!queued_direct(&sent, id, 41, 9200));
    assert!(!queued_direct(&sent, id, 42, 9201));
    sent.retry_status.insert(id);
    assert!(!queued_direct(&sent, id, 42, 9200));
    sent.retry_status.clear();
    sent.snapshot.rules[0].tunnel_assignment = Some(TunnelAssignment::default());
    assert!(!queued_direct(&sent, id, 42, 9200));
    sent.snapshot.rules[0].tunnel_assignment = None;
    sent.snapshot.rules[0].version = 41;
    assert!(!queued_direct(&sent, id, 42, 9200));
    sent.snapshot.rules[0].version = 42;
    sent.snapshot.rules[0].listen_port_end = 9201;
    assert!(!queued_direct(&sent, id, 42, 9200));
}
