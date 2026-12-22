//! New hub with empty in-memory maps, same database, key and authenticated node.
use super::*;
use relvo_panel_core::hub::db::DbRouteStatusSink;
use sea_orm::ConnectionTrait;

impl Fixture {
    async fn restart(&mut self, mut ws: Socket) -> Socket {
        ws.close(None).await.unwrap();
        wait_until(|| !self.hub.is_connected(self.node), "old session closed").await;
        DbRouteStatusSink::reset_on_startup(&self.db).await.unwrap();
        self.hub = Hub::from_state(
            &self.state,
            Arc::new(Ed25519Signer::new(self.signer.clone())),
            HubLimits::default(),
        )
        .unwrap();
        self.addr = serve_hub(self.hub.clone()).await;
        self.connect().await
    }

    async fn stored_digest(&self) -> Option<Vec<u8>> {
        self.db
            .query_one_raw(sea_orm::Statement::from_sql_and_values(
                sea_orm::DbBackend::Sqlite,
                "SELECT confirmed_hash FROM node_snapshot_view WHERE node_id = ?",
                [self.node.into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "confirmed_hash")
            .unwrap()
    }
}

#[tokio::test]
async fn durable_resume_requires_current_epoch_wire_hash_and_all_committed_reports() {
    let mut f = Fixture::new().await;
    f.create(2).await;
    let mut ws = f.connect().await;
    let full = f.full(resume(&mut ws, 0, &[]).await, 2);
    let version = full.config_version;
    let hash = &full.snapshot_hash;
    assert!(f.stored_digest().await.is_none());
    ws = f.restart(ws).await;
    f.full(resume(&mut ws, version, hash).await, 2);
    report(&mut ws, f.node, &full.rules[..1]).await;
    ws = f.restart(ws).await;
    f.check_pending(1, version).await;
    // A real ACK alone is insufficient when another rule was never applied.
    assert_eq!(f.stored_digest().await.unwrap().len(), 32);
    f.full(resume(&mut ws, version, hash).await, 2);
    report(&mut ws, f.node, &full.rules).await;
    ws = f.restart(ws).await;
    assert!(matches!(
        resume(&mut ws, version, hash).await,
        Payload::UpToDate(_)
    ));
    f.check_pending(2, version).await;
    report(&mut ws, f.node, &full.rules).await;
    for (v, digest) in [
        (version, vec![0; 32]),
        (version, vec![]),
        (version + 1, hash.clone()),
    ] {
        ws = f.restart(ws).await;
        f.full(resume(&mut ws, v, &digest).await, 2);
    }
    ws = f.restart(ws).await;
    write(
        &mut ws,
        Payload::ResumeCheck(ResumeCheck {
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            cluster_epoch: "another-cluster".into(),
            config_version: version,
            snapshot_hash: hash.clone(),
            ..Default::default()
        }),
    )
    .await;
    f.full(frame(&mut ws).await, 2);
    // Even matching status rows and a valid full digest need the stored confirmation.
    f.db.execute_unprepared("UPDATE node_snapshot_view SET confirmed_hash=NULL")
        .await
        .unwrap();
    ws = f.restart(ws).await;
    f.check_pending(2, version).await;
    f.full(resume(&mut ws, version, hash).await, 2);
    f.finish(ws).await;
}

#[tokio::test]
async fn durable_delta_confirmation_rebuilds_baseline_and_is_revoked_on_ack_rollback() {
    let mut f = Fixture::new().await;
    let mut ws = f.connect().await;
    f.full(resume(&mut ws, 0, &[]).await, 0);
    f.create(1).await;
    f.hub.push_snapshot_to(f.node).await.unwrap();
    let Payload::SignedDeltaBatch(delta) = frame(&mut ws).await else {
        panic!("expected signed delta")
    };
    let Some(DeltaOp::Rule(rule)) = &delta.ops[0].op else {
        panic!("expected new route")
    };
    let version = delta.target_version;
    let hash = &delta.snapshot_hash;
    report(&mut ws, f.node, std::slice::from_ref(rule)).await;
    ws = f.restart(ws).await;
    f.check_pending(1, version).await;
    for _ in 0..2 {
        assert!(matches!(
            resume(&mut ws, version, hash).await,
            Payload::UpToDate(_)
        ));
    }
    report(&mut ws, f.node, std::slice::from_ref(rule)).await;
    assert!(matches!(
        resume(&mut ws, version, hash).await,
        Payload::UpToDate(_)
    ));
    f.check(1, version).await;
    reject_updates(&f).await;
    let mut failed = status(f.node, rule);
    failed.sync_state = SyncState::Failed.into();
    failed.actual_listen_port = 0;
    write(&mut ws, Payload::RouteStatusReport(failed)).await;
    assert!(
        matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "status_persist_failed")
    );
    assert!(f.stored_digest().await.is_none());
    f.db.execute_unprepared("DROP TRIGGER reject_ack")
        .await
        .unwrap();
    ws = f.restart(ws).await;
    let full = f.full(resume(&mut ws, version, hash).await, 1);
    report(&mut ws, f.node, &full.rules).await;
    ws = f.restart(ws).await;
    // The applied checkpoint supersedes the previous wire-kind hash.
    f.full(resume(&mut ws, version, hash).await, 1);
    ws = f.restart(ws).await;
    assert!(matches!(
        resume(&mut ws, version, &full.snapshot_hash).await,
        Payload::UpToDate(_)
    ));
    f.finish(ws).await;
}

#[tokio::test]
async fn delayed_ack_cannot_confirm_a_generation_after_the_node_changed() {
    let mut f = Fixture::new().await;
    f.create(1).await;
    let mut ws = f.connect().await;
    let first = f.full(resume(&mut ws, 0, &[]).await, 1);
    // Model a concurrent route transaction winning the node lock before the
    // earlier ACK, while the published view has not yet been rebuilt.
    f.db.execute_unprepared("UPDATE node SET config_version = config_version + 1")
        .await
        .unwrap();
    report(&mut ws, f.node, &first.rules).await;
    ws = f.restart(ws).await;
    assert!(f.stored_digest().await.is_none());
    let current = f.full(
        resume(&mut ws, first.config_version, &first.snapshot_hash).await,
        1,
    );
    assert_eq!(first.config_version + 1, current.config_version);
    assert_ne!(first.snapshot_hash, current.snapshot_hash);
    report(&mut ws, f.node, &first.rules).await;
    ws = f.restart(ws).await;
    assert!(f.stored_digest().await.is_none());
    f.full(
        resume(&mut ws, current.config_version, &current.snapshot_hash).await,
        1,
    );
    report(&mut ws, f.node, &current.rules).await;
    ws = f.restart(ws).await;
    assert!(matches!(
        resume(&mut ws, current.config_version, &current.snapshot_hash).await,
        Payload::UpToDate(_)
    ));
    f.finish(ws).await;
}

impl Fixture {
    async fn gate(&self, pending: bool, writes: i64) {
        let row = self
            .db
            .query_one_raw(sea_orm::Statement::from_sql_and_values(
                sea_orm::DbBackend::Sqlite,
                "SELECT status_pending, (SELECT COUNT(*) FROM session_writes) AS writes
             FROM node_snapshot_view WHERE node_id = ?",
                [self.node.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<bool>("", "status_pending").unwrap(), pending);
        assert_eq!(row.try_get::<i64>("", "writes").unwrap(), writes);
    }

    async fn guard_history(&self) {
        for action in ["INSERT", "UPDATE", "DELETE"] {
            self.db
                .execute_unprepared(&format!(
                    "CREATE TRIGGER reject_{action} BEFORE {action} ON route_node_status
                 BEGIN SELECT RAISE(ABORT, 'rewrote a verified listener'); END"
                ))
                .await
                .unwrap();
        }
        self.db.execute_unprepared(
            "CREATE TABLE session_writes (pending BOOLEAN NOT NULL);
             CREATE TRIGGER count_gate AFTER UPDATE OF status_pending ON node_snapshot_view
             BEGIN INSERT INTO session_writes VALUES (NEW.status_pending); END;
             CREATE TRIGGER reject_view BEFORE UPDATE OF version, fingerprint, confirmed_hash ON node_snapshot_view
             BEGIN SELECT RAISE(ABORT, 'rewrote a verified view'); END;"
        ).await.unwrap();
    }
}

async fn unchanged(ws: &mut Socket, full: &FullSnapshot) {
    assert!(matches!(
        resume(ws, full.config_version, &full.snapshot_hash).await,
        Payload::UpToDate(_)
    ));
}

#[tokio::test]
async fn repeated_304_keeps_raw_receipts_but_never_combines_partial_sessions() {
    let mut f = Fixture::new().await;
    f.create(8).await;
    let mut first = f.connect().await;
    let full = f.full(resume(&mut first, 0, &[]).await, 8);
    let version = full.config_version;
    report(&mut first, f.node, &full.rules).await;
    unchanged(&mut first, &full).await;
    f.check(8, version).await;
    f.guard_history().await;
    f.gate(false, 0).await;

    // Clean disconnect, process restart and authentication each attempt to
    // invalidate old readiness. Only the first one may write anything.
    let mut partial = f.restart(first).await;
    unchanged(&mut partial, &full).await;
    f.gate(true, 1).await;
    f.check_pending(8, version).await;
    report(&mut partial, f.node, &full.rules[..1]).await;
    unchanged(&mut partial, &full).await;
    f.check_pending(8, version).await;
    let mut next = f.connect().await;
    unchanged(&mut next, &full).await;
    drop(partial);
    report(&mut next, f.node, &full.rules[1..]).await;
    report(&mut next, f.node, &full.rules[1..]).await;
    let mut stale = status(f.node, &full.rules[0]);
    stale.version -= 1;
    write(&mut next, Payload::RouteStatusReport(stale)).await;
    let mut wrong = status(f.node, &full.rules[0]);
    wrong.actual_listen_port += 1;
    write(&mut next, Payload::RouteStatusReport(wrong)).await;
    assert!(
        matches!(frame(&mut next).await, Payload::ErrorDetail(e) if e.code == "route_not_bound")
    );
    unchanged(&mut next, &full).await;
    f.gate(true, 1).await;
    f.check_pending(8, version).await;
    let raw = route_node_status::Entity::find().all(&f.db).await.unwrap();
    assert_eq!(raw.len(), 8);
    assert!(
        raw.iter()
            .all(|row| row.state == "synced" && row.actual_listen_port.is_some())
    );

    report(&mut next, f.node, &full.rules[..1]).await;
    unchanged(&mut next, &full).await;
    f.gate(false, 2).await;
    f.check(8, version).await;
    let mut cold = f.restart(next).await;
    unchanged(&mut cold, &full).await;
    f.gate(true, 3).await;
    f.check_pending(8, version).await;
    report(&mut cold, f.node, &full.rules).await;
    unchanged(&mut cold, &full).await;
    f.gate(false, 4).await;
    f.check(8, version).await;
    f.finish(cold).await;
}

#[tokio::test]
async fn failed_release_leaves_historical_ports_hidden_and_demands_replay() {
    let mut f = Fixture::new().await;
    f.create(2).await;
    let mut ws = f.connect().await;
    let full = f.full(resume(&mut ws, 0, &[]).await, 2);
    report(&mut ws, f.node, &full.rules).await;
    unchanged(&mut ws, &full).await;
    ws = f.restart(ws).await;
    unchanged(&mut ws, &full).await;
    report(&mut ws, f.node, &full.rules[..1]).await;
    unchanged(&mut ws, &full).await;
    f.db.execute_unprepared(
        "CREATE TRIGGER reject_ack BEFORE UPDATE OF status_pending ON node_snapshot_view
         WHEN NEW.status_pending = FALSE BEGIN SELECT RAISE(ABORT, 'failed release'); END",
    )
    .await
    .unwrap();
    report(&mut ws, f.node, &full.rules[1..]).await;
    assert!(
        matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "status_persist_failed")
    );
    wait_until(|| !f.hub.is_connected(f.node), "failed final batch closed").await;
    f.check_pending(2, full.config_version).await;
    assert!(f.stored_digest().await.is_none());
    f.db.execute_unprepared("DROP TRIGGER reject_ack")
        .await
        .unwrap();
    let mut fresh = f.connect().await;
    f.full(
        resume(&mut fresh, full.config_version, &full.snapshot_hash).await,
        2,
    );
    f.check_pending(2, full.config_version).await;
    report(&mut fresh, f.node, &full.rules).await;
    unchanged(&mut fresh, &full).await;
    f.check(2, full.config_version).await;
    f.finish(fresh).await;
}

#[tokio::test]
async fn failed_disconnect_marker_clears_ports_in_a_separate_transaction() {
    let f = Fixture::new().await;
    f.create(2).await;
    let mut ws = f.connect().await;
    let full = f.full(resume(&mut ws, 0, &[]).await, 2);
    report(&mut ws, f.node, &full.rules).await;
    unchanged(&mut ws, &full).await;
    f.check(2, full.config_version).await;
    f.db.execute_unprepared(
        "CREATE TRIGGER reject_mask BEFORE UPDATE OF status_pending ON node_snapshot_view
         WHEN NEW.status_pending = TRUE BEGIN SELECT RAISE(ABORT, 'failed mask'); END",
    )
    .await
    .unwrap();
    ws.close(None).await.unwrap();
    wait_until(
        || !f.hub.is_connected(f.node),
        "offline after failed marker",
    )
    .await;
    f.check_pending(2, full.config_version).await;
    let raw = route_node_status::Entity::find().all(&f.db).await.unwrap();
    assert_eq!(raw.len(), 2);
    assert!(
        raw.iter()
            .all(|r| r.state == "pending" && r.actual_listen_port.is_none())
    );
    f.db.execute_unprepared("DROP TRIGGER reject_mask")
        .await
        .unwrap();
    let mut next = f.connect().await;
    unchanged(&mut next, &full).await;
    f.check_pending(2, full.config_version).await;
    report(&mut next, f.node, &full.rules).await;
    unchanged(&mut next, &full).await;
    f.check(2, full.config_version).await;
    f.finish(next).await;
}

#[path = "restart/inactive.rs"]
mod inactive;
