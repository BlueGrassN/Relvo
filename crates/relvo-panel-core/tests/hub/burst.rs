//! Real bounded WebSocket + signed projections + transactional SQLite.
//! The test peer controls the interruption point, so the missing tail is
//! deterministic even when the machine can drain every frame immediately.

use super::*;
use relvo_panel_core::dto::route::BatchRoutesRequest;
use relvo_proto::v1::{FullSnapshot, SyncState};
use std::collections::HashSet;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

struct Fixture {
    db: sea_orm::DatabaseConnection,
    path: std::path::PathBuf,
    state: AppState,
    hub: Arc<Hub>,
    addr: std::net::SocketAddr,
    node: Uuid,
    workspace: Uuid,
    group: Uuid,
    key: SigningKey,
    signer: SigningKey,
}

async fn frame(ws: &mut Socket) -> Payload {
    let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
        panic!("expected a binary control message");
    };
    ControlEnvelope::decode(bytes).unwrap().payload.unwrap()
}

async fn write(ws: &mut Socket, payload: Payload) {
    ws.send(Message::Binary(
        envelope(payload, "", "").encode_to_vec().into(),
    ))
    .await
    .unwrap();
}

async fn resume(ws: &mut Socket, version: u64, hash: &[u8]) -> Payload {
    write(
        ws,
        Payload::ResumeCheck(ResumeCheck {
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            cluster_epoch: EPOCH.into(),
            config_version: version,
            snapshot_hash: hash.to_owned(),
            ..Default::default()
        }),
    )
    .await;
    frame(ws).await
}

impl Fixture {
    async fn new() -> Self {
        let (db, path) = migrated_temp_db().await;
        let key = generate_keypair().unwrap();
        let signer = generate_keypair().unwrap();
        let (workspace, group, node) =
            seed_ws_group_node(&db, &public_key_to_hex(&key.verifying_key())).await;
        let (tx, _rx) = broadcast::channel::<PanelEvent>(256);
        let mut state = AppState::new(
            db.clone(),
            Arc::new(AllowAll),
            Arc::new(NoExternal),
            Arc::new(CaptureBus { tx }),
            "/tmp/relvo-hub-test",
        );
        EPOCH.clone_into(&mut state.cluster_epoch);
        let hub = Hub::from_state(
            &state,
            Arc::new(Ed25519Signer::new(signer.clone())),
            HubLimits::default(),
        )
        .unwrap();
        let addr = serve_hub(hub.clone()).await;
        Self {
            db,
            path,
            state,
            hub,
            addr,
            node,
            workspace,
            group,
            key,
            signer,
        }
    }

    async fn connect(&self) -> Socket {
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/agent", self.addr))
            .await
            .unwrap();
        let Payload::Challenge(ch) = frame(&mut ws).await else {
            panic!("challenge")
        };
        write(
            &mut ws,
            Payload::AuthResponse(auth_response(
                &self.key,
                self.node,
                &ch.nonce,
                ch.server_unix,
                ch.server_unix,
                EPOCH,
            )),
        )
        .await;
        assert!(matches!(frame(&mut ws).await, Payload::AuthResult(r) if r.accepted));
        ws
    }

    fn full(&self, payload: Payload, count: usize) -> FullSnapshot {
        let Payload::FullSnapshot(full) = payload else {
            panic!("expected signed full snapshot")
        };
        assert_eq!(full.rules.len(), count);
        assert_eq!(full_snapshot_hash(&full).as_slice(), &full.snapshot_hash);
        verify_sig(
            &self.signer.verifying_key(),
            &full.snapshot_hash,
            full.panel_signature.as_slice().try_into().unwrap(),
        )
        .unwrap();
        full
    }

    async fn create(&self, count: u16) {
        let items: Vec<_> = (0..count)
            .map(|i| {
                json!({
                    "workspace_id": self.workspace,
                    "ingress_group_id": self.group,
                    "protocol": "tcp", "matcher_type": "port",
                    "matcher_value": (18_100 + i).to_string(),
                    "targets": [{"host": "origin.example", "port": 443}]
                })
            })
            .collect();
        let request: BatchRoutesRequest = serde_json::from_value(json!({
            "mode": "atomic", "items": items,
        }))
        .unwrap();
        let result = RouteService::from_state(&self.state)
            .batch(&request, None)
            .await
            .unwrap();
        assert_eq!(result.results.len(), usize::from(count));
        assert!(result.results.iter().all(|row| row.ok));
    }

    async fn stage(&self, count: usize) {
        self.create(1).await;
        let template = route::Entity::find().one(&self.db).await.unwrap().unwrap();
        for chunk in (1..count).collect::<Vec<_>>().chunks(100) {
            let rows = chunk.iter().map(|i| {
                let mut row = template.clone();
                row.id = Uuid::new_v4();
                row.matcher_value = (20_000 + i).to_string();
                route::ActiveModel::from(row)
            });
            route::Entity::insert_many(rows)
                .exec_without_returning(&self.db)
                .await
                .unwrap();
        }
    }

    async fn check(&self, synced: usize, version: u64) {
        let rows = route_node_status::current().all(&self.db).await.unwrap();
        let acknowledged: HashSet<_> = rows
            .iter()
            .filter(|r| {
                r.node_id == self.node
                    && r.state == "synced"
                    && r.last_error.is_empty()
                    && u64::try_from(r.applied_version).unwrap() == version
            })
            .map(|r| r.route_id)
            .collect();
        assert_eq!(acknowledged.len(), synced);
    }

    async fn check_pending(&self, delivered: usize, version: u64) {
        let rows = route_node_status::current().all(&self.db).await.unwrap();
        assert!(rows.iter().all(|r| r.node_id == self.node
            && r.state == "pending"
            && r.last_error.is_empty()
            && r.actual_listen_port.is_none()));
        assert_eq!(
            rows.iter()
                .filter(|r| u64::try_from(r.applied_version) == Ok(version))
                .count(),
            delivered
        );
    }

    async fn finish(self, mut ws: Socket) {
        ws.close(None).await.unwrap();
        wait_until(|| !self.hub.is_connected(self.node), "WS drained").await;
        self.db.close().await.unwrap();
        std::fs::remove_file(self.path).unwrap();
    }
}

fn status(node: Uuid, rule: &RuleSpec) -> RouteNodeStatusReport {
    RouteNodeStatusReport {
        node_id: node.to_string(),
        rule_id: rule.rule_id.clone(),
        version: rule.version,
        sync_state: SyncState::Applied.into(),
        actual_listen_port: rule.listen_port_start,
        reported_at_unix: now_unix(),
        ..Default::default()
    }
}

async fn report(ws: &mut Socket, node: Uuid, rules: &[RuleSpec]) {
    for rule in rules {
        ws.feed(Message::Binary(
            envelope(Payload::RouteStatusReport(status(node, rule)), "", "")
                .encode_to_vec()
                .into(),
        ))
        .await
        .unwrap();
    }
    ws.flush().await.unwrap();
}

#[tokio::test]
async fn reconnect_304_cannot_claim_a_port_before_the_new_session_binds() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let f = Fixture::new().await;
        f.create(2).await;
        let mut first = f.connect().await;
        let full = f.full(resume(&mut first, 0, &[]).await, 2);
        report(&mut first, f.node, &full.rules).await;
        assert!(matches!(
            resume(&mut first, full.config_version, &full.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        f.check(2, full.config_version).await;
        // Replacement without waiting for a clean disconnect.
        let mut next = f.connect().await;
        f.check_pending(2, full.config_version).await;
        assert!(matches!(
            resume(&mut next, full.config_version, &full.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        f.check_pending(2, full.config_version).await;
        drop(first);
        report(&mut next, f.node, &full.rules[1..]).await;
        let mut failed = status(f.node, &full.rules[0]);
        failed.sync_state = SyncState::Failed.into();
        failed.actual_listen_port = 0;
        write(&mut next, Payload::RouteStatusReport(failed)).await;
        f.full(
            resume(&mut next, full.config_version, &full.snapshot_hash).await,
            2,
        );
        f.check(1, full.config_version).await;
        let read = || {
            route_node_status::Entity::find_by_id((
                Uuid::parse_str(&full.rules[0].rule_id).unwrap(),
                f.node,
            ))
        };
        let row = read().one(&f.db).await.unwrap().unwrap();
        assert_eq!(row.state, "failed");
        assert_eq!(row.actual_listen_port, None);
        relvo_panel_core::hub::db::DbRouteStatusSink::reset_on_startup(&f.db)
            .await
            .unwrap();
        f.check(0, full.config_version).await;
        assert_eq!(read().one(&f.db).await.unwrap().unwrap().state, "failed");
        f.finish(next).await;
    })
    .await
    .expect("listener confirmation deadline");
}

#[tokio::test]
async fn online_batch_reconnect_requires_actual_missing_reports_and_preserves_failures() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let f = Fixture::new().await;
        let mut ws = f.connect().await;
        f.full(resume(&mut ws, 0, &[]).await, 0);
        f.create(64).await;
        f.hub.push_snapshot_to(f.node).await.unwrap();
        let full = f.full(frame(&mut ws).await, 64);
        report(&mut ws, f.node, &full.rules[..33]).await;
        ws.close(None).await.unwrap();
        wait_until(|| !f.hub.is_connected(f.node), "closed partial WS").await;
        f.check_pending(33, full.config_version).await;

        let mut ws = f.connect().await;
        let replay = f.full(
            resume(&mut ws, full.config_version, &full.snapshot_hash).await,
            64,
        );
        assert_eq!(replay.snapshot_hash, full.snapshot_hash);
        f.check_pending(33, full.config_version).await;
        report(&mut ws, f.node, &replay.rules).await;
        let mut failed = status(f.node, &replay.rules[63]);
        failed.sync_state = SyncState::Failed.into();
        failed.actual_listen_port = 0;
        failed.error = Some(ErrorDetail {
            code: "apply_failed".into(),
            ..Default::default()
        });
        write(&mut ws, Payload::RouteStatusReport(failed)).await;
        f.full(
            resume(&mut ws, full.config_version, &full.snapshot_hash).await,
            64,
        );
        f.check(63, full.config_version).await;
        let row = route_node_status::Entity::find_by_id((
            Uuid::parse_str(&replay.rules[63].rule_id).unwrap(),
            f.node,
        ))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
        assert_eq!(row.state, "failed");
        assert!(row.last_error.starts_with("apply_failed"));
        report(&mut ws, f.node, &replay.rules[63..]).await;
        assert!(matches!(
            resume(&mut ws, full.config_version, &full.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        f.check(64, full.config_version).await;
        f.finish(ws).await;
    })
    .await
    .expect("online batch deadline");
}

#[tokio::test]
async fn ten_thousand_status_frames_across_a_default_depth_ws_fill_missing_rows() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let f = Fixture::new().await;
        f.stage(10_000).await;
        let mut ws = f.connect().await;
        let full = f.full(resume(&mut ws, 0, &[]).await, 10_000);
        report(&mut ws, f.node, &full.rules).await;
        assert!(matches!(
            resume(&mut ws, full.config_version, &full.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        f.check(10_000, full.config_version).await;
        f.finish(ws).await;
    })
    .await
    .expect("large signed snapshot deadline");
}

#[tokio::test]
async fn delta_replay_adopts_full_hash_and_denies_unbound_or_future_acks() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let f = Fixture::new().await;
        let mut ws = f.connect().await;
        f.full(resume(&mut ws, 0, &[]).await, 0);
        f.create(1).await;
        f.hub.push_snapshot_to(f.node).await.unwrap();
        let Payload::SignedDeltaBatch(delta) = frame(&mut ws).await else {
            panic!("expected signed delta")
        };
        assert_eq!(delta_snapshot_hash(&delta).as_slice(), &delta.snapshot_hash);
        verify_sig(
            &f.signer.verifying_key(),
            &delta.snapshot_hash,
            delta.panel_signature.as_slice().try_into().unwrap(),
        )
        .unwrap();
        let replay = f.full(
            resume(&mut ws, delta.target_version, &delta.snapshot_hash).await,
            1,
        );
        let mut forged = status(Uuid::new_v4(), &replay.rules[0]);
        write(&mut ws, Payload::RouteStatusReport(forged.clone())).await;
        assert!(
            matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "node_mismatch")
        );
        forged.node_id = f.node.to_string();
        forged.version += 1;
        write(&mut ws, Payload::RouteStatusReport(forged.clone())).await;
        assert!(
            matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "route_not_bound")
        );
        forged.version -= 1;
        forged.rule_id = Uuid::new_v4().to_string();
        write(&mut ws, Payload::RouteStatusReport(forged)).await;
        assert!(
            matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "route_not_bound")
        );
        f.check(0, delta.target_version).await;
        report(&mut ws, f.node, &replay.rules).await;
        assert!(matches!(
            resume(&mut ws, delta.target_version, &replay.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        f.check(1, delta.target_version).await;
        f.finish(ws).await;
    })
    .await
    .expect("delta replay deadline");
}

// Behave like a deployed agent. The application-level error alone does
// not provoke a ResumeCheck. Only a server-initiated close leads to a
// new authenticated connection with the existing snapshot hash.
async fn reconnect_on_close(
    f: &Fixture,
    mut ws: Socket,
    full: &FullSnapshot,
) -> (Socket, FullSnapshot) {
    use sea_orm::ConnectionTrait;
    let mut errors = 0;
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(bytes) => {
                let envelope = ControlEnvelope::decode(bytes).unwrap();
                assert!(
                    matches!(envelope.payload, Some(Payload::ErrorDetail(e)) if e.code == "status_persist_failed")
                );
                errors += 1;
            }
            Message::Close(_) => break,
            _ => panic!("unexpected WS frame"),
        }
    }
    assert!(errors > 0);
    assert!(!f.hub.is_connected(f.node));
    f.db.execute_unprepared("DROP TRIGGER reject_ack")
        .await
        .unwrap();
    let mut next = f.connect().await;
    let replay = f.full(
        resume(&mut next, full.config_version, &full.snapshot_hash).await,
        full.rules.len(),
    );
    assert_eq!(full.snapshot_hash, replay.snapshot_hash);
    (next, replay)
}

async fn reject_updates(f: &Fixture) {
    use sea_orm::ConnectionTrait;
    f.db.execute_unprepared("CREATE TRIGGER reject_ack BEFORE UPDATE ON route_node_status BEGIN SELECT RAISE(ABORT,'test'); END").await.unwrap();
}

#[tokio::test]
async fn failed_transaction_forces_reconnect_and_stale_results_cannot_undo_recovery() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let f = Fixture::new().await;
        f.create(2).await;
        let mut ws = f.connect().await;
        let full = f.full(resume(&mut ws, 0, &[]).await, 2);
        reject_updates(&f).await;
        report(&mut ws, f.node, &full.rules).await;
        let (mut ws, replay) = reconnect_on_close(&f, ws, &full).await;
        f.check(0, full.config_version).await;
        report(&mut ws, f.node, &replay.rules).await;
        let mut old = status(f.node, &replay.rules[0]);
        old.sync_state = SyncState::Failed.into();
        old.actual_listen_port = 0;
        old.version -= 1;
        write(&mut ws, Payload::RouteStatusReport(old)).await;
        assert!(matches!(
            resume(&mut ws, full.config_version, &full.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        f.check(2, full.config_version).await;
        f.finish(ws).await;
    })
    .await
    .expect("rollback and recovery deadline");
}

#[tokio::test]
async fn previous_success_cannot_hide_an_uncommitted_same_generation_failure() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let f = Fixture::new().await;
        f.create(1).await;
        let mut ws = f.connect().await;
        let full = f.full(resume(&mut ws, 0, &[]).await, 1);
        report(&mut ws, f.node, &full.rules).await;
        assert!(matches!(
            resume(&mut ws, full.config_version, &full.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        reject_updates(&f).await;
        let mut failed = status(f.node, &full.rules[0]);
        failed.sync_state = SyncState::Failed.into();
        failed.actual_listen_port = 0;
        write(&mut ws, Payload::RouteStatusReport(failed.clone())).await;
        let (mut ws, replay) = reconnect_on_close(&f, ws, &full).await;
        f.check_pending(1, full.config_version).await;
        // Neither a requested checkpoint nor the replay itself clears
        // the outstanding write.
        f.full(resume(&mut ws, 0, &[]).await, 1);
        f.full(
            resume(&mut ws, replay.config_version, &replay.snapshot_hash).await,
            1,
        );
        write(&mut ws, Payload::RouteStatusReport(failed)).await;
        f.full(
            resume(&mut ws, replay.config_version, &replay.snapshot_hash).await,
            1,
        );
        f.check(0, full.config_version).await;
        report(&mut ws, f.node, &replay.rules).await;
        assert!(matches!(
            resume(&mut ws, full.config_version, &full.snapshot_hash).await,
            Payload::UpToDate(_)
        ));
        f.finish(ws).await;
    })
    .await
    .expect("same-version retry deadline");
}

#[path = "burst/restart.rs"]
mod restart;

#[path = "burst/buffer.rs"]
mod buffer;
