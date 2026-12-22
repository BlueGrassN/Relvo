//! Exercise the immediate push and the debounced creation on authenticated
//! slots. An independent second node provides a barrier between windows.
use super::*;
use relvo_proto::v1::RouteLifecycleState;

#[tokio::test]
async fn one_immediate_creation_does_not_delay_status_with_a_second_projection() {
    let world = make_world(HubLimits::default());
    let (db, path) = migrated_temp_db().await;
    let key = generate_keypair().unwrap();
    let (workspace, group, node) =
        seed_ws_group_node(&db, &public_key_to_hex(&key.verifying_key())).await;
    world
        .keys
        .map
        .lock()
        .unwrap()
        .insert(node, key.verifying_key());
    let (_sender, mut output) = connect_db_agent(&world.hub, node, &key).await;
    assert!(matches!(
        next_payload(&mut output).await,
        Payload::CrlUpdate(_)
    ));
    let other = Uuid::new_v4();
    let mut peer = baseline(&world, other).await;

    let request = serde_json::from_value(json!({
        "workspace_id":workspace,"ingress_group_id":group,"protocol":"tcp",
        "matcher_type":"port","matcher_value":"18081",
        "targets":[{"host":"origin.example","port":443}]
    }))
    .unwrap();
    let routes = RouteService::new(db.clone());
    let (tx, _) = routes.begin_operations(BTreeSet::new()).await.unwrap();
    let staged = routes.create_in(&tx, &request).await.unwrap();
    let id = staged.model().id;
    let change = routes
        .begin_port_change_in(&tx, workspace, &staged)
        .await
        .unwrap();
    let _pending = change.watch_current(&world.hub).unwrap();
    tx.commit().await.unwrap();
    let mut rule = sample_rule(&id.to_string(), 1);
    rule.lifecycle_state = RouteLifecycleState::Active.into();
    rule.listen_port_start = 18081;
    rule.listen_port_end = 18081;
    world.snapshots.set(
        node,
        NodeSnapshot::new(EPOCH, 1, vec![rule.clone()], vec![]),
    );
    world
        .snapshots
        .routes
        .lock()
        .unwrap()
        .insert(id, vec![node, peer.node_id]);
    world.hub.push_snapshot_to(node).await.unwrap();
    let Payload::SignedDeltaBatch(delta) = next_payload(&mut output).await else {
        panic!("missing signed direct listener");
    };
    verify_delta_signed(&world, &delta);
    let before = world.snapshots.calls.load(Ordering::SeqCst);
    world.hub.start_pump().await;
    set_version(&world, &peer, other, 2);
    publish(
        &world,
        "route.changed",
        json!({"route_id":id, "action":"created"}),
    );
    expect_delta(&world, &mut peer, other, 2).await;
    set_version(&world, &peer, other, 3);
    publish(
        &world,
        "route.changed",
        json!({"route_id":other, "action":"updated"}),
    );
    expect_delta(&world, &mut peer, other, 3).await;
    assert_eq!(world.snapshots.calls.load(Ordering::SeqCst) - before, 2);

    // A second change in the same window still invalidates the node.
    rule.version = 2;
    rule.targets[0].port = 444;
    world
        .snapshots
        .set(node, NodeSnapshot::new(EPOCH, 2, vec![rule], vec![]));
    for action in ["created", "updated"] {
        publish(
            &world,
            "route.changed",
            json!({"route_id":id, "action":action}),
        );
    }
    let Payload::SignedDeltaBatch(update) = next_payload(&mut output).await else {
        panic!("missed the concurrent edit");
    };
    verify_delta_signed(&world, &update);
    assert_eq!(update.target_version, 2);
    assert!(matches!(&update.ops[0].op, Some(DeltaOp::Rule(r)) if r.targets[0].port == 444));
    world.hub.stop_pump().await;
    drop(change);
    drop(routes);
    db.close().await.unwrap();
    std::fs::remove_file(path).unwrap();
}
