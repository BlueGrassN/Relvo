#![cfg(test)]

use super::{
    DeliveryHealth, INACTIVE_NOTICE, NodeSnapshot, SentBaseline, Uuid, classify,
    delivery_confirmed, status,
};
use relvo_proto::v1::{RouteLifecycleState, RuleSpec};

fn active() -> (RuleSpec, status::Model) {
    let id = Uuid::new_v4();
    let rule = RuleSpec {
        rule_id: id.to_string(),
        version: 4,
        lifecycle_state: RouteLifecycleState::Active.into(),
        listen_port_start: 8282,
        ..Default::default()
    };
    let row = status::Model {
        node_id: Uuid::new_v4(),
        route_id: id,
        state: "synced".into(),
        last_error: String::new(),
        reported_version: 4,
        applied_version: 4,
        actual_listen_port: Some(8282),
        updated_at: chrono::Utc::now(),
    };
    (rule, row)
}

#[test]
fn delivery_requires_the_same_confirmation_as_the_status_transaction() {
    let (rule, row) = active();
    let node = row.node_id;
    let mut sent = SentBaseline {
        snapshot: NodeSnapshot::new("epoch", 4, vec![rule], vec![]),
        expected_hash: [7; 32],
        confirmed: true,
        retry_status: std::collections::HashSet::new(),
    };
    for wire in [sent.snapshot.full_hash, [7; 32]] {
        sent.expected_hash = wire;
        let receipt = sent.snapshot.confirmation(node, &wire).hash;
        assert!(delivery_confirmed(node, &sent, Some(&receipt)));
        assert!(!delivery_confirmed(node, &sent, Some(&wire)));
        assert!(!delivery_confirmed(Uuid::new_v4(), &sent, Some(&receipt)));
        assert!(!delivery_confirmed(node, &sent, None));
        sent.confirmed = false;
        assert!(!delivery_confirmed(node, &sent, Some(&receipt)));
        sent.confirmed = true;
    }
}

#[test]
fn current_session_needs_complete_receipts_and_exact_ports() {
    let (rule, row) = active();
    let snap = NodeSnapshot::new("epoch", 4, vec![rule], vec![]);
    assert_eq!(
        classify(&snap, 4, vec![row.clone()], true),
        DeliveryHealth::Applied
    );
    assert_eq!(classify(&snap, 4, vec![], true), DeliveryHealth::Pending);
    assert_eq!(
        classify(&snap, 4, vec![row.clone()], false),
        DeliveryHealth::Pending
    );
    let mut stale = row;
    stale.actual_listen_port = Some(8283);
    assert_eq!(
        classify(&snap, 4, vec![stale.clone()], true),
        DeliveryHealth::Pending
    );
    stale.state = "failed".into();
    stale.actual_listen_port = None;
    assert_eq!(
        classify(&snap, 4, vec![stale.clone()], false),
        DeliveryHealth::Failed
    );
    stale.reported_version = 3;
    assert_eq!(
        classify(&snap, 4, vec![stale], true),
        DeliveryHealth::Pending
    );
}

#[test]
fn acknowledged_suspension_and_empty_view_need_no_live_port() {
    let (mut rule, mut row) = active();
    rule.lifecycle_state = RouteLifecycleState::Paused.into();
    row.state = "pending".into();
    row.applied_version = 3;
    row.actual_listen_port = None;
    let snap = NodeSnapshot::new("epoch", 4, vec![rule], vec![]);
    assert_eq!(
        classify(&snap, 4, vec![row.clone()], true),
        DeliveryHealth::Pending
    );
    row.last_error = INACTIVE_NOTICE.into();
    assert_eq!(classify(&snap, 4, vec![row], true), DeliveryHealth::Applied);
    let empty = NodeSnapshot::new("epoch", 4, vec![], vec![]);
    assert_eq!(classify(&empty, 4, vec![], true), DeliveryHealth::Applied);
}
