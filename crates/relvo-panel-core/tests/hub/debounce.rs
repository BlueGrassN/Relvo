//! Exercise the running event pump over an authenticated session.

use super::*;

#[path = "creation.rs"]
mod creation;

fn publish(world: &World, event_type: &str, payload: serde_json::Value) {
    world
        .bus_tx
        .send(PanelEvent {
            event_id: Uuid::new_v4(),
            event_type: event_type.to_owned(),
            actor_id: None,
            payload,
            occurred_at_unix: now_unix(),
        })
        .expect("publish to the running pump");
}

fn set_version(world: &World, agent: &Agent, route: Uuid, version: u64) {
    let rule = sample_rule(&route.to_string(), version);
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(
            EPOCH,
            version,
            vec![rule, sample_rule("unchanged", 1)],
            vec![],
        ),
    );
}

async fn baseline(world: &World, route: Uuid) -> Agent {
    let mut agent = connect(world).await;
    set_version(world, &agent, route, 1);
    let Payload::FullSnapshot(full) = resume(&mut agent, EPOCH, 0, vec![], 1).await else {
        panic!("expected signed baseline");
    };
    verify_full_signed(world, &full);
    agent
}

async fn expect_delta(world: &World, agent: &mut Agent, route: Uuid, version: u64) {
    let Payload::SignedDeltaBatch(batch) = next_payload(&mut agent.out_rx).await else {
        panic!("expected signed delta");
    };
    verify_delta_signed(world, &batch);
    assert_eq!(batch.base_version, version - 1);
    assert_eq!(batch.target_version, version);
    assert_eq!(batch.ops.len(), 1);
    assert!(
        matches!(&batch.ops[0].op, Some(DeltaOp::Rule(rule)) if rule.rule_id == route.to_string())
    );
}

#[tokio::test]
async fn default_window_delivers_successive_isolated_signed_changes_promptly() {
    let limits = HubLimits::default();
    assert!(!limits.debounce.is_zero() && limits.debounce <= Duration::from_millis(10));
    let world = make_world(limits);
    let route = Uuid::new_v4();
    let mut agent = baseline(&world, route).await;
    world.hub.start_pump().await;

    // Separate windows by awaiting each delivery. Allow ample scheduler
    // slack across the series while still catching the old 150 ms per change.
    tokio::time::timeout(Duration::from_millis(300), async {
        for version in 2..=5 {
            set_version(&world, &agent, route, version);
            publish(&world, "route.changed", json!({"route_id": route}));
            expect_delta(&world, &mut agent, route, version).await;
        }
    })
    .await
    .expect("four independent route changes should not incur long debounce waits");
    world.hub.stop_pump().await;
}

#[tokio::test]
async fn burst_coalesces_per_node_and_projects_quota_and_status_events() {
    let route = Uuid::new_v4();
    let other = Uuid::new_v4();
    let world = make_world_with_hints(route, "user-1");
    let mut first = baseline(&world, route).await;
    let mut second = baseline(&world, other).await;
    let before = world.snapshots.calls.load(Ordering::SeqCst);
    set_version(&world, &first, route, 2);
    set_version(&world, &second, other, 2);
    world.hub.start_pump().await;

    // Queue the burst without yielding. Only the final global status change
    // makes the other node dirty, so its delta proves the burst was consumed.
    for _ in 0..8 {
        publish(&world, "route.changed", json!({"route_id": route}));
    }
    publish(&world, "quota_exceeded", json!({"route_id": route}));
    publish(
        &world,
        "node.status_changed",
        json!({"node_id": first.node_id}),
    );

    let Payload::QuotaBudgetHint(hint) = next_payload(&mut first.out_rx).await else {
        panic!("expected inline quota hint before the batch flush");
    };
    assert_eq!(hint.user_id, "user-1");
    assert_eq!(
        hint.budget_state,
        i32::from(relvo_proto::v1::QuotaBudgetState::HardFuse)
    );
    expect_delta(&world, &mut first, route, 2).await;
    expect_delta(&world, &mut second, other, 2).await;
    assert_eq!(
        world.snapshots.calls.load(Ordering::SeqCst) - before,
        2,
        "only one snapshot read per dirty node, even when hashes would hide duplicate pushes"
    );
    world.hub.stop_pump().await;
}

#[tokio::test]
async fn explicit_longer_window_defers_delivery() {
    let debounce = Duration::from_millis(100);
    let world = make_world(HubLimits {
        debounce,
        ..HubLimits::default()
    });
    let route = Uuid::new_v4();
    let mut agent = baseline(&world, route).await;
    set_version(&world, &agent, route, 2);
    world.hub.start_pump().await;
    let start = tokio::time::Instant::now();
    publish(&world, "route.changed", json!({"route_id": route}));
    expect_delta(&world, &mut agent, route, 2).await;
    assert!(start.elapsed() >= debounce, "explicit window was bypassed");
    world.hub.stop_pump().await;
}

#[tokio::test]
async fn quota_cutoff_refreshes_other_recipients_only_when_the_grant_runs_out() {
    let (route, sibling) = (Uuid::new_v4(), Uuid::new_v4());
    let world = make_world(HubLimits::default());
    let mut first = baseline(&world, route).await;
    let mut second = baseline(&world, sibling).await;
    world
        .snapshots
        .routes
        .lock()
        .unwrap()
        .insert(route, vec![first.node_id]);
    world.hub.start_pump().await;
    let start = world.snapshots.calls.load(Ordering::SeqCst);
    set_version(&world, &first, route, 2);
    set_version(&world, &second, sibling, 2);
    publish(
        &world,
        "quota_exceeded",
        json!({"route_id":route, "grant_exhausted":false}),
    );
    expect_delta(&world, &mut first, route, 2).await;
    assert_eq!(world.snapshots.calls.load(Ordering::SeqCst) - start, 1);

    // The second event is collected within the same debounce window.
    publish(&world, "route.changed", json!({"route_id":route}));
    publish(
        &world,
        "quota_exceeded",
        json!({"route_id":route, "grant_exhausted":true}),
    );
    expect_delta(&world, &mut second, sibling, 2).await;

    set_version(&world, &second, sibling, 3);
    publish(
        &world,
        "quota_exceeded",
        json!({"route_id":route, "grant_exhausted":true}),
    );
    expect_delta(&world, &mut second, sibling, 3).await;
    world.hub.stop_pump().await;
}
