//! A signed suspension is an expected outcome, never a live listener.
use super::*;
use relvo_proto::v1::{ErrorDetail, RouteLifecycleState as Lifecycle};

fn inactive(node: Uuid, rule: &RuleSpec) -> RouteNodeStatusReport {
    RouteNodeStatusReport {
        sync_state: SyncState::Pending.into(),
        actual_listen_port: 0,
        error: Some(ErrorDetail {
            code: "inactive".into(),
            message: "rule lifecycle is not active".into(),
            ..Default::default()
        }),
        ..status(node, rule)
    }
}

async fn paused_fixture(count: usize) -> (Fixture, Socket, FullSnapshot) {
    let f = Fixture::new().await;
    f.create(3).await;
    f.db.execute_unprepared(&format!(
        "UPDATE route SET lifecycle_state='suspended' WHERE id IN (SELECT id FROM route LIMIT {count})"
    )).await.unwrap();
    let mut ws = f.connect().await;
    let full = f.full(resume(&mut ws, 0, &[]).await, 3);
    assert_eq!(
        full.rules
            .iter()
            .filter(|r| r.lifecycle_state == i32::from(Lifecycle::SuspendedQuota))
            .count(),
        count
    );
    (f, ws, full)
}

async fn send_statuses(ws: &mut Socket, node: Uuid, full: &FullSnapshot) {
    for rule in &full.rules {
        let row = if rule.lifecycle_state == i32::from(Lifecycle::Active) {
            status(node, rule)
        } else {
            inactive(node, rule)
        };
        write(ws, Payload::RouteStatusReport(row)).await;
    }
}

async fn check_unchanged(paused: usize) {
    let (mut f, mut ws, full) = paused_fixture(paused).await;
    send_statuses(&mut ws, f.node, &full).await;
    unchanged(&mut ws, &full).await;
    f.check(3 - paused, full.config_version).await;
    assert_eq!(f.stored_digest().await.unwrap().len(), 32);
    f.guard_history().await;
    ws = f.restart(ws).await;
    unchanged(&mut ws, &full).await;
    f.gate(true, 1).await;
    f.check(0, full.config_version).await;
    send_statuses(&mut ws, f.node, &full).await;
    unchanged(&mut ws, &full).await;
    f.gate(false, 2).await;
    f.check(3 - paused, full.config_version).await;
    let rows = route_node_status::current().all(&f.db).await.unwrap();
    assert_eq!(
        rows.iter()
            .filter(|row| row.state == "pending"
                && row.last_error == "inactive: rule lifecycle is not active"
                && row.actual_listen_port.is_none()
                && row.applied_version == 0
                && u64::try_from(row.reported_version) == Ok(full.config_version))
            .count(),
        paused
    );
    f.finish(ws).await;
}

#[tokio::test]
async fn mixed_view_survives_restart_without_row_writes() {
    check_unchanged(1).await;
}

#[tokio::test]
async fn all_suspended_survive_restart_without_row_writes() {
    check_unchanged(3).await;
}

#[tokio::test]
async fn empty_restart_requires_the_complete_matching_view() {
    let mut f = Fixture::new().await;
    let mut ws = f.connect().await;
    let full = f.full(resume(&mut ws, 0, &[]).await, 0);
    assert_eq!(full.egress_policies, Vec::new());
    f.guard_history().await;
    ws = f.restart(ws).await;
    unchanged(&mut ws, &full).await;
    f.gate(false, 2).await;
    let mut invalid = full.snapshot_hash.clone();
    invalid[0] ^= 1;
    for (version, digest) in [
        (full.config_version, invalid),
        (full.config_version, Vec::new()),
        (full.config_version + 1, full.snapshot_hash.clone()),
    ] {
        ws = f.restart(ws).await;
        f.full(resume(&mut ws, version, &digest).await, 0);
    }
    f.finish(ws).await;
}

#[tokio::test]
async fn inactive_does_not_replace_the_last_applied_generation() {
    let mut f = Fixture::new().await;
    f.create(1).await;
    let mut ws = f.connect().await;
    let live = f.full(resume(&mut ws, 0, &[]).await, 1);
    send_statuses(&mut ws, f.node, &live).await;
    unchanged(&mut ws, &live).await;
    f.check(1, live.config_version).await;
    let id = live.rules[0].rule_id.parse().unwrap();
    RouteService::from_state(&f.state)
        .suspend(id, None)
        .await
        .unwrap();
    ws = f.restart(ws).await;
    let paused = f.full(resume(&mut ws, 0, &[]).await, 1);
    assert!(paused.config_version > live.config_version);
    assert_ne!(live.snapshot_hash, paused.snapshot_hash);
    send_statuses(&mut ws, f.node, &paused).await;
    unchanged(&mut ws, &paused).await;
    f.guard_history().await;
    ws = f.restart(ws).await;
    unchanged(&mut ws, &paused).await;
    send_statuses(&mut ws, f.node, &paused).await;
    unchanged(&mut ws, &paused).await;
    f.gate(false, 2).await;
    let row = route_node_status::current()
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.state, "pending");
    assert_eq!(row.actual_listen_port, None);
    assert_eq!(u64::try_from(row.applied_version), Ok(live.config_version));
    assert_eq!(
        u64::try_from(row.reported_version),
        Ok(paused.config_version)
    );
    f.finish(ws).await;
}

#[tokio::test]
async fn inactive_ack_requires_the_signed_lifecycle_and_no_listener() {
    let (mut f, mut ws, full) = paused_fixture(1).await;
    let active = full
        .rules
        .iter()
        .find(|r| r.lifecycle_state == i32::from(Lifecycle::Active))
        .unwrap();
    let paused = full
        .rules
        .iter()
        .find(|r| r.lifecycle_state != i32::from(Lifecycle::Active))
        .unwrap();
    for fake in [inactive(f.node, active), status(f.node, paused)] {
        write(&mut ws, Payload::RouteStatusReport(fake)).await;
        assert!(
            matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "route_not_bound")
        );
    }
    let mut listening = inactive(f.node, paused);
    listening.actual_listen_port = 18100;
    write(&mut ws, Payload::RouteStatusReport(listening)).await;
    assert!(matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "invalid_status"));
    assert!(f.stored_digest().await.is_none());
    send_statuses(&mut ws, f.node, &full).await;
    unchanged(&mut ws, &full).await;
    f.guard_history().await;
    ws = f.restart(ws).await;
    unchanged(&mut ws, &full).await;
    for rule in full.rules.iter().filter(|r| r.rule_id != paused.rule_id) {
        write(&mut ws, Payload::RouteStatusReport(status(f.node, rule))).await;
    }
    let mut stale = inactive(f.node, paused);
    stale.version -= 1;
    write(&mut ws, Payload::RouteStatusReport(stale)).await;
    unchanged(&mut ws, &full).await;
    f.gate(true, 1).await;
    f.check(0, full.config_version).await;
    write(
        &mut ws,
        Payload::RouteStatusReport(inactive(f.node, paused)),
    )
    .await;
    unchanged(&mut ws, &full).await;
    f.gate(false, 2).await;
    f.check(2, full.config_version).await;
    f.finish(ws).await;
}

#[tokio::test]
async fn ordinary_pending_missing_or_failed_reports_still_force_replay() {
    let (mut f, mut ws, full) = paused_fixture(3).await;
    let version = full.config_version;
    let digest = &full.snapshot_hash;
    let mut bad = inactive(f.node, &full.rules[2]);
    for kind in ["missing", "pending", "unexpected", "failed"] {
        for rule in &full.rules[..2] {
            write(&mut ws, Payload::RouteStatusReport(inactive(f.node, rule))).await;
        }
        match kind {
            "missing" => {}
            "pending" => bad.error = None,
            "unexpected" => {
                bad = inactive(f.node, &full.rules[2]);
                bad.error.as_mut().unwrap().message.push('!');
            }
            "failed" => {
                bad = inactive(f.node, &full.rules[2]);
                bad.sync_state = SyncState::Failed.into();
            }
            _ => unreachable!(),
        }
        if kind != "missing" {
            write(&mut ws, Payload::RouteStatusReport(bad.clone())).await;
        }
        f.full(resume(&mut ws, version, digest).await, 3);
        ws = f.restart(ws).await;
        f.full(resume(&mut ws, version, digest).await, 3);
        f.check(0, version).await;
    }
    send_statuses(&mut ws, f.node, &full).await;
    unchanged(&mut ws, &full).await;
    f.db.execute_unprepared("UPDATE node_snapshot_view SET confirmed_hash=NULL")
        .await
        .unwrap();
    ws = f.restart(ws).await;
    f.full(resume(&mut ws, version, digest).await, 3);
    f.finish(ws).await;
}
