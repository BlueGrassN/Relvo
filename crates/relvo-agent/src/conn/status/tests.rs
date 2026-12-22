#![cfg(test)]

use std::collections::BTreeMap;

use relvo_proto::v1::{
    ErrorDetail, RuleDeltaOp, RuleSpec, SignedDeltaBatch, SyncState, rule_delta_op::Op,
};
use uuid::Uuid;

use super::*;
use crate::snapshot::Snapshot;

fn snapshot(count: u128) -> Snapshot {
    Snapshot {
        cluster_epoch: "current".into(),
        config_version: 7,
        snapshot_hash: [2; 32],
        issued_at_unix: 5,
        rules: (1..=count)
            .map(|n| {
                let id = Uuid::from_u128(n);
                let rule = RuleSpec {
                    rule_id: id.to_string(),
                    version: 7,
                    ..Default::default()
                };
                (id, rule)
            })
            .collect(),
        egress: BTreeMap::new(),
    }
}

fn delta(op: Op) -> ControlEnvelope {
    ControlEnvelope {
        msg_id: "delta".into(),
        payload: Some(Payload::SignedDeltaBatch(SignedDeltaBatch {
            base_version: 6,
            target_version: 7,
            advance_row_versions: true,
            ops: vec![RuleDeltaOp { op: Some(op) }],
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn results(view: &Snapshot) -> Vec<RouteNodeStatusReport> {
    view.rules
        .values()
        .map(|rule| RouteNodeStatusReport {
            rule_id: rule.rule_id.clone(),
            version: rule.version,
            actual_listen_port: 3456,
            sync_state: SyncState::Applied.into(),
            ..Default::default()
        })
        .collect()
}

fn failed(row: &mut RouteNodeStatusReport) {
    row.sync_state = SyncState::Failed.into();
    row.actual_listen_port = 0;
    row.error = Some(ErrorDetail {
        code: "bind_conflict".into(),
        ..Default::default()
    });
}

#[test]
fn last_changed_listener_precedes_retained_rows_without_masking_errors() {
    let reports = Reports::default();
    let view = snapshot(10_000);
    let changed = &view.rules[&Uuid::from_u128(10_000)];
    let request = delta(Op::Rule(changed.clone()));
    let ticket = reports.begin("current");
    reports.verified(ticket, &request, &view, Uuid::from_u128(17), 7);
    let mut rows = results(&view);
    failed(&mut rows[0]);
    reports.complete(ticket, &request, rows.clone());
    let mut batch = reports.lock();
    for state in [SyncState::Received, SyncState::Bound, SyncState::Applied] {
        let row = batch.pop().unwrap();
        assert_eq!(row.sync_state, i32::from(state));
        assert_eq!(row.rule_id, changed.rule_id);
        assert_eq!(row.version, 7);
    }
    rows.pop();
    for row in rows {
        assert_eq!(batch.pop(), Some(row));
    }
    assert!(batch.pop().is_none());
}

#[test]
fn failed_delta_never_emits_a_bound_or_applied_result_for_the_changed_rule() {
    let reports = Reports::default();
    let view = snapshot(2);
    let request = delta(Op::Rule(view.rules[&Uuid::from_u128(2)].clone()));
    let ticket = reports.begin("current");
    reports.verified(ticket, &request, &view, Uuid::from_u128(17), 7);
    let mut rows = results(&view);
    failed(&mut rows[1]);
    reports.complete(ticket, &request, rows.clone());
    let mut batch = reports.lock();
    assert_eq!(
        batch.pop().unwrap().sync_state,
        i32::from(SyncState::Received)
    );
    rows.reverse();
    for row in rows {
        assert_eq!(batch.pop(), Some(row));
    }
    assert!(batch.pop().is_none());
}

#[test]
fn deleted_rule_has_no_synthetic_status_and_a_new_ticket_fences_late_results() {
    let reports = Reports::default();
    let view = snapshot(2);
    let request = delta(Op::DeleteRule(Uuid::from_u128(3).to_string()));
    let ticket = reports.begin("current");
    reports.verified(ticket, &request, &view, Uuid::from_u128(17), 7);
    assert!(reports.lock().pop().is_none());
    let rows = results(&view);
    reports.complete(ticket, &request, rows.clone());
    reports.begin("new session");
    reports.complete(ticket, &request, rows.clone());
    assert_eq!(reports.lock().retained, rows);
}

fn request(id: &str) -> ControlEnvelope {
    ControlEnvelope {
        msg_id: id.to_owned(),
        correlation_id: "correlation".into(),
        ..Default::default()
    }
}

fn status(id: u64) -> RouteNodeStatusReport {
    RouteNodeStatusReport {
        rule_id: id.to_string(),
        version: 10,
        sync_state: SyncState::Applied.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn burst_preserves_order_and_retries_before_recovery() {
    let reports = Reports::default();
    let mut rows: Vec<_> = (0..10_000).map(status).collect();
    rows[0].sync_state = SyncState::Failed.into();
    reports.replace(reports.begin("A"), &request("batch"), rows);
    let (ticket, first) = reports.next().await;
    let mut recovered = vec![status(0)];
    reports.recovered(&mut recovered, 30);
    assert_eq!(recovered, [] as [RouteNodeStatusReport; 0]);
    reports.retry(ticket, first);
    for id in 0..10_000 {
        let (_, item) = reports.next().await;
        assert_eq!(item.reply_to, "batch");
        assert_eq!(item.correlation_id, "correlation");
        let Some(Payload::RouteStatusReport(row)) = item.payload else {
            panic!("route status")
        };
        assert_eq!(row.rule_id, id.to_string());
        let expected = if id == 0 {
            SyncState::Failed
        } else {
            SyncState::Applied
        };
        assert_eq!(row.sync_state, i32::from(expected));
    }
    let Some(Payload::RouteStatusReport(last)) = reports.next().await.1.payload else {
        panic!("recovery")
    };
    assert_eq!(last.rule_id, "0");
    assert_eq!(last.reported_at_unix, 30);
    assert_eq!(last.sync_state, i32::from(SyncState::Applied));
}

#[tokio::test]
async fn matching_version_does_not_authorize_another_request() {
    let reports = Reports::default();
    reports.replace(
        reports.begin("A"),
        &request("first"),
        vec![status(1), status(2)],
    );
    let (previous, interrupted) = reports.next().await;
    let late = reports.begin("A");
    let current = reports.begin("B");
    assert!(reports.session_epoch(late).is_none());
    assert_eq!(reports.session_epoch(current).as_deref(), Some("B"));
    reports.replace(late, &request("first"), vec![status(2)]);
    let waiting = reports.next();
    tokio::pin!(waiting);
    assert!(futures_util::poll!(&mut waiting).is_pending());
    reports.replace(current, &request("first"), vec![status(3)]);
    reports.retry(previous, interrupted);
    reports.replace(late, &request("first"), vec![status(4)]);
    let Some(Payload::RouteStatusReport(current)) = waiting.await.1.payload else {
        panic!("replacement")
    };
    assert_eq!(current.rule_id, "3");
    assert!(futures_util::poll!(Box::pin(reports.next())).is_pending());
}

#[tokio::test]
async fn retained_retry_precedes_recovery_and_new_request_drops_both_queues() {
    let reports = Reports::default();
    let view = snapshot(4);
    let changed = delta(Op::Rule(view.rules[&Uuid::from_u128(4)].clone()));
    let ticket = reports.begin("first");
    reports.verified(ticket, &changed, &view, Uuid::from_u128(17), 7);
    let mut rows = results(&view);
    let mut recovered = vec![rows[0].clone()];
    failed(&mut rows[0]);
    reports.complete(ticket, &changed, rows.clone());
    for _ in 0..3 {
        let Some(Payload::RouteStatusReport(row)) = reports.next().await.1.payload else {
            panic!("expected delta status")
        };
        assert_eq!(row.rule_id, rows[3].rule_id);
    }
    let (issued, interrupted) = reports.next().await;
    assert_eq!(issued, ticket);
    reports.recovered(&mut recovered, 12);
    reports.retry(issued, interrupted);
    let Some(Payload::RouteStatusReport(first)) = reports.next().await.1.payload else {
        panic!("expected retry")
    };
    assert_eq!(first, rows[0]);
    let replacement = reports.begin("second");
    reports.replace(replacement, &request("second"), vec![status(50)]);
    let (issued, row) = reports.next().await;
    assert_eq!(issued, replacement);
    assert_eq!(row.payload, Some(Payload::RouteStatusReport(status(50))));
    assert!(futures_util::poll!(Box::pin(reports.next())).is_pending());
}

#[tokio::test]
async fn retained_delta_is_lazy_and_fenced_even_for_identical_version_and_request() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let reports = Reports::default();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let retained = (0_u32..10_000).map(move |index| {
        calls.fetch_add(1, Ordering::Relaxed);
        status(index.into())
    });
    let request = request("same");
    let ticket = reports.begin("original");
    reports.replace(ticket, &request, vec![]);
    let mut bad = status(10_001);
    failed(&mut bad);
    let changed = status(10_000);
    reports.complete_delta(ticket, vec![changed.clone(), bad.clone()], retained);
    let mut bound = changed.clone();
    bound.sync_state = SyncState::Bound.into();
    for expected in [bound, changed, bad] {
        let (issued, row) = reports.next().await;
        assert_eq!(issued, ticket);
        assert_eq!(row.payload, Some(Payload::RouteStatusReport(expected)));
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    let (issued, interrupted) = reports.next().await;
    let mut recovery = vec![status(0)];
    reports.recovered(&mut recovery, 30);
    reports.retry(issued, interrupted);
    assert_eq!(
        reports.next().await.1.payload,
        Some(Payload::RouteStatusReport(status(0)))
    );
    assert_eq!(count.load(Ordering::Relaxed), 1);
    let newer = reports.begin("new");
    reports.complete_delta(ticket, vec![status(31)], std::iter::empty());
    assert!(futures_util::poll!(Box::pin(reports.next())).is_pending());
    reports.replace(newer, &request, vec![status(32)]);
    reports.complete_delta(ticket, vec![], std::iter::once(status(33)));
    let (issued, row) = reports.next().await;
    assert_eq!(issued, newer);
    assert_eq!(row.payload, Some(Payload::RouteStatusReport(status(32))));
    assert!(futures_util::poll!(Box::pin(reports.next())).is_pending());
    assert_eq!(count.load(Ordering::Relaxed), 1);
}

#[test]
fn compact_retained_failures_are_drained_before_recoveries() {
    let reports = Reports::default();
    let ticket = reports.begin("current");
    reports.replace(ticket, &request("delta"), vec![]);
    let mut unhealthy = status(1);
    failed(&mut unhealthy);
    reports.complete_delta(ticket, vec![], std::iter::once(unhealthy.clone()));
    reports.recovered(&mut vec![status(1)], 12);
    let mut batch = reports.lock();
    assert_eq!(batch.pop(), Some(unhealthy));
    let mut recovered = status(1);
    recovered.reported_at_unix = 12;
    assert_eq!(batch.pop(), Some(recovered));
    assert!(batch.pop().is_none());
}
