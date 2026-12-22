//! Listener allocation follows the same ingress placement as node snapshots.
use super::*;
use relvo_panel_core::{
    dto::{NodeGroupMemberDto, NodeGroupMembersRequest},
    hub::{SnapshotSource, snapshot_db::DbSnapshotSource},
    services::node_group::NodeGroupService,
};

fn member(group_id: Uuid, node_id: Uuid) -> NodeGroupMemberDto {
    NodeGroupMemberDto {
        group_id,
        node_id,
        priority: 0,
        weight: 1,
        is_backup: true,
    }
}

#[tokio::test]
async fn disjoint_groups_reuse_wildcard_ports_and_publish_only_their_own_rules() {
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let first = make_req(w.ws, w.group_in, "18100");
    let mut second = make_req(w.ws, w.group_hybrid, "18100");
    second.targets[0].port = 8443;
    let saved = routes
        .batch(
            &BatchRoutesRequest {
                mode: BatchMode::Atomic,
                items: vec![first, second],
            },
            None,
        )
        .await
        .unwrap();
    let source = DbSnapshotSource::new(w.db.clone(), "port-scope");
    for (index, node, port) in [(0, w.node_in, 443), (1, w.node_hybrid, 8443)] {
        let snapshot = source.preview(node).await.unwrap();
        assert_eq!(snapshot.rules.len(), 1);
        let actual = &snapshot.rules[0];
        assert_eq!(
            actual.rule_id,
            saved.results[index].route_id.unwrap().to_string()
        );
        assert_eq!(actual.targets[0].port, port);
    }
    let patch = RouteUpdateRequest {
        ingress_group_id: Some(w.group_in),
        ..Default::default()
    };
    let second_id = saved.results[1].route_id.unwrap();
    assert_eq!(
        routes
            .update(second_id, &patch, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    w.close().await;
}

#[tokio::test]
async fn pinned_nodes_can_reuse_a_port_within_one_group_but_group_wide_rules_cannot() {
    let w = setup(PolicySpec::default()).await;
    seed_member(&w.db, w.group_in, w.node_hybrid).await;
    let routes = w.routes();
    let pinned = |id| {
        let mut req = make_req(w.ws, w.group_in, "18100");
        req.pinned_ingress_node_id = Some(id);
        req
    };
    let mut overlap = make_req(w.ws, w.group_hybrid, "18099-18101");
    overlap.protocol = Protocol::TcpUdp;
    overlap.listen_ip_override = Some("192.0.2.2".into());
    let batch = routes
        .batch(
            &BatchRoutesRequest {
                mode: BatchMode::BestEffort,
                items: vec![
                    pinned(w.node_in),
                    pinned(w.node_hybrid),
                    pinned(w.node_hybrid),
                    make_req(w.ws, w.group_in, "18100"),
                    overlap,
                ],
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        batch.results.iter().map(|r| r.ok).collect::<Vec<_>>(),
        [true, true, false, false, false]
    );
    for entry in &batch.results[2..] {
        assert_eq!(entry.error.as_ref().unwrap().code, ErrorCode::Conflict);
    }
    w.close().await;
}

#[tokio::test]
async fn overlapping_groups_and_empty_groups_cannot_claim_a_held_socket() {
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    seed_member(&w.db, w.group_in, w.node_hybrid).await;
    let route = routes
        .create(&make_req(w.ws, w.group_in, "18105"), None)
        .await
        .unwrap();
    routes.suspend(route.id, None).await.unwrap();
    let other_ws = Uuid::new_v4();
    seed_workspace(&w.db, other_ws, "other").await;
    let empty = Uuid::new_v4();
    seed_group(&w.db, empty, "empty", "ingress").await;
    for group in [w.group_hybrid, empty] {
        let other = make_req(other_ws, group, "18105");
        assert_eq!(
            routes.create(&other, None).await.unwrap_err().code,
            ErrorCode::Conflict
        );
    }
    routes
        .create(&make_req(w.ws, empty, "18106"), None)
        .await
        .unwrap();
    assert_eq!(
        routes
            .create(&make_req(w.ws, w.group_hybrid, "18106"), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    w.close().await;
}

#[tokio::test]
async fn membership_changes_cannot_merge_conflicting_listeners() {
    let w = setup(PolicySpec::default()).await;
    let groups = NodeGroupService::from_state(&w.state);
    let routes = w.routes();
    let held = routes
        .create(&make_req(w.ws, w.group_in, "18100-18105"), None)
        .await
        .unwrap();
    routes.suspend(held.id, None).await.unwrap();
    routes
        .create(&make_req(w.ws, w.group_hybrid, "18102"), None)
        .await
        .unwrap();
    let before = node_version(&w.db, w.node_in).await;
    let proposed = member(w.group_hybrid, w.node_in);
    let err = groups
        .add_member(w.group_hybrid, proposed.clone())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    let err = groups
        .replace_members(
            w.group_hybrid,
            NodeGroupMembersRequest {
                members: vec![proposed.clone()],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    let after = groups.list_members(w.group_hybrid).await.unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].node_id, w.node_hybrid);
    assert_eq!(node_version(&w.db, w.node_in).await, before);
    routes.delete(held.id, None).await.unwrap();
    groups.add_member(w.group_hybrid, proposed).await.unwrap();
    w.close().await;
}

#[tokio::test]
async fn automatic_ports_and_pending_port_changes_follow_actual_ingress() {
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let mut first = make_req(w.ws, w.group_hybrid, "18000");
    first.pinned_ingress_node_id = Some(w.node_hybrid);
    let first = routes.create(&first, None).await.unwrap();
    let mut change = routes.begin_port_change(w.ws, first.id).await.unwrap();
    change.apply(Some(18001), &[], None).await.unwrap();
    let blocked = make_req(w.ws, w.group_hybrid, "18000");
    assert_eq!(
        routes.create(&blocked, None).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    for next in [18000, 18001, 18002] {
        let allocated = routes
            .create(&make_req(w.ws, w.group_in, ""), None)
            .await
            .unwrap();
        assert_eq!(allocated.listen_port_start, next);
    }
    change.confirm().await.unwrap();
    drop(change);
    routes.create(&blocked, None).await.unwrap();
    w.close().await;
}

#[tokio::test]
async fn retained_sockets_move_with_the_group_until_a_port_change_finishes() {
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let groups = NodeGroupService::from_state(&w.state);
    let first = routes
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .unwrap();
    routes
        .create(&make_req(w.ws, w.group_hybrid, "18100"), None)
        .await
        .unwrap();
    let mut change = routes.begin_port_change(w.ws, first.id).await.unwrap();
    change.apply(Some(18101), &[], None).await.unwrap();
    let proposed = member(w.group_in, w.node_hybrid);
    assert_eq!(
        groups
            .add_member(w.group_in, proposed.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    change.confirm().await.unwrap();
    drop(change);
    groups.add_member(w.group_in, proposed).await.unwrap();
    w.close().await;
}

#[tokio::test]
async fn pending_port_change_restores_the_original_port_after_the_last_member_leaves() {
    use relvo_panel_core::hub::{Hub, HubLimits, signer::Ed25519Signer};
    use tokio::time::{Duration, Instant};

    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let groups = NodeGroupService::from_state(&w.state);
    let key = relvo_crypto::ed25519::generate_keypair().unwrap();
    let hub = Hub::from_state(
        &w.state,
        Arc::new(Ed25519Signer::new(key)),
        HubLimits::default(),
    )
    .unwrap();
    let route = routes
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .unwrap();
    let mut change = routes.begin_port_change(w.ws, route.id).await.unwrap();
    change.apply(Some(18101), &[], None).await.unwrap();
    groups.remove_member(w.group_in, w.node_in).await.unwrap();
    assert_eq!(
        change.confirm().await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert!(
        change
            .restore_until(&hub, Instant::now() + Duration::from_secs(5))
            .await
    );
    let restored = routes.get(route.id).await.unwrap();
    assert_eq!(restored.matcher_value, "18100");
    assert_eq!(restored.listen_port_start, 18100);
    assert_eq!(restored.listen_port_end, 18100);
    w.close().await;
}

#[tokio::test]
async fn equivalent_bind_addresses_share_a_socket_on_the_same_node() {
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18100");
    for ip in ["2001:db8::1", "2001:db8::2"] {
        req.listen_ip_override = Some(ip.to_owned());
        routes.create(&req, None).await.unwrap();
    }
    for ip in ["2001:0db8:0:0:0:0:0:1", "0:0:0:0:0:0:0:0"] {
        req.listen_ip_override = Some(ip.to_owned());
        assert_eq!(
            routes.create(&req, None).await.unwrap_err().code,
            ErrorCode::Conflict
        );
    }
    w.close().await;
}

#[tokio::test]
async fn sqlite_contending_workspaces_commit_one_listener_on_the_same_node() {
    use relvo_panel_core::entity::route;
    let w = setup(PolicySpec::default()).await;
    let second = Uuid::new_v4();
    let other = Uuid::new_v4();
    seed_workspace(&w.db, second, "second").await;
    seed_group(&w.db, other, "also-shared", "ingress").await;
    seed_member(&w.db, other, w.node_in).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let spawn = |ws, group| {
        let barrier = Arc::clone(&barrier);
        let routes = w.routes();
        tokio::spawn(async move {
            let request = make_req(ws, group, "18443");
            barrier.wait().await;
            routes.create(&request, None).await
        })
    };
    let (a, b) = tokio::join!(spawn(w.ws, w.group_in), spawn(second, other));
    let ((Ok(winner), Err(rejected)) | (Err(rejected), Ok(winner))) = (a.unwrap(), b.unwrap())
    else {
        panic!("exactly one workspace must acquire the shared listener");
    };
    assert_eq!(rejected.code, ErrorCode::Conflict);
    let committed = route::Entity::find().all(&w.db).await.unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].id, winner.id);
    assert_eq!(winner.listen_port_start, 18443);
    w.close().await;
}

#[cfg(feature = "postgres")]
async fn two_waiters_on_node(lock: &sea_orm::DatabaseTransaction) {
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    // The second waiter may queue behind the first one on a tuple lock.
    // Only follow wait chains rooted in this transaction's own backend.
    let query = Statement::from_string(
        DbBackend::Postgres,
        r"
        WITH RECURSIVE blocked(pid) AS (
            SELECT pg_backend_pid()
            UNION
            SELECT l.pid FROM pg_locks l JOIN blocked b
                ON b.pid = ANY(pg_blocking_pids(l.pid))
            WHERE NOT l.granted
        )
        SELECT count(*) - 1 AS waiting FROM blocked
    ",
    );
    loop {
        let count = lock
            .query_one_raw(query.clone())
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "waiting")
            .unwrap();
        if count == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "needs a disposable PostgreSQL database in RELVO_TEST_POSTGRES_URL"]
async fn postgres_rechecks_the_occupied_port_after_waiting_for_the_node_lock() {
    use sea_orm::{QuerySelect, TransactionTrait};

    postgres(async |conn| {
        let db = conn.clone();
        let routes = RouteService::new(db.clone());
        let ws = Uuid::new_v4();
        seed_workspace(&db, ws, "workspace").await;
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let other = Uuid::new_v4();
        let common_node = Uuid::new_v4();
        let other_node = Uuid::new_v4();
        seed_node(&db, common_node, "shared", "", "", "shared.example:9000").await;
        seed_node(&db, other_node, "other", "", "", "other.example:9000").await;
        for (group, label, node) in [
            (first, "first", common_node),
            (second, "second", common_node),
            (other, "other", other_node),
        ] {
            seed_group(&db, group, label, "ingress").await;
            seed_member(&db, group, node).await;
        }
        let a = make_req(ws, first, "18443");
        // Distinct workspace locks must not serialize these requests ahead
        // of the shared node. A different node stays usable during the wait.
        let ws_b = Uuid::new_v4();
        let ws_c = Uuid::new_v4();
        seed_workspace(&db, ws_b, "second").await;
        seed_workspace(&db, ws_c, "third").await;
        let b = make_req(ws_b, second, "18443");
        let c = make_req(ws_c, other, "18443");
        let lock = db.begin().await.unwrap();
        node::Entity::find_by_id(common_node)
            .lock_exclusive()
            .one(&lock)
            .await
            .unwrap()
            .unwrap();
        let release = async {
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
                two_waiters_on_node(&lock).await;
                routes
                    .create(&c, None)
                    .await
                    .expect("a separate node must not block this port");
            })
            .await
            .expect("both shared claims wait while the unrelated port commits");
            lock.commit().await.unwrap();
        };
        let (a, b, ()) = tokio::join!(routes.create(&a, None), routes.create(&b, None), release);
        assert_ne!(a.is_ok(), b.is_ok());
        assert_eq!(
            a.err().or_else(|| b.err()).unwrap().code,
            ErrorCode::Conflict
        );
    })
    .await;
}

#[cfg(feature = "postgres")]
pub(super) async fn postgres(test: impl AsyncFn(&DatabaseConnection)) {
    use futures_util::FutureExt;
    use sea_orm::{ConnectOptions, ConnectionTrait, Database};

    let url = std::env::var("RELVO_TEST_POSTGRES_URL").unwrap();
    let admin = Database::connect(&url).await.unwrap();
    let schema = format!("ingress_ports_{}", Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = ConnectOptions::new(url);
    options
        .set_schema_search_path(schema.clone())
        .max_connections(4);
    let db = Database::connect(options).await.unwrap();
    let scenario = std::panic::AssertUnwindSafe(async {
        Migrator::up(&db, None).await.unwrap();
        test(&db).await;
    });
    let result = Box::pin(scenario.catch_unwind()).await;
    db.close().await.unwrap();
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}
