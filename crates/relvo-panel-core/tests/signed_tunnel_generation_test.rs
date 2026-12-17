//! A new signed role or its removal must never reuse older signed bytes at an
//! unchanged generation, even after restart, group rollover or a failed upgrade.
#[path = "fixtures/generation_db.rs"]
mod fixture;
use fixture::{assert_versions, database_through, exec, group, node, route};
use relvo_panel_core::dto::{NodeGroupMemberDto, NodeGroupMembersRequest};
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::services::node_group::NodeGroupService;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::MigratorTrait;
use uuid::Uuid;

#[tokio::test]
async fn snapshot_views_start_empty_and_restart_preserves_node_versions() {
    let db = database_through(16).await;
    let recipient = node(&db, "recipient", 12).await;
    Migrator::up(&db, None).await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    assert_versions(&db, &[(recipient, 12)]).await;
    let schema = sea_orm_migration::SchemaManager::new(&db);
    assert!(schema.has_table("node_snapshot_view").await.unwrap());
    db.close().await.unwrap();
}

#[tokio::test]
async fn replacing_group_refreshes_removed_and_remaining_ingress_and_receiving_hops() {
    let db = database_through(16).await;
    let workspace = Uuid::new_v4();
    exec(
        &db,
        "INSERT INTO workspace (id, kind, name, status) VALUES (?, 'team', 'group', 'active')",
        vec![workspace.into()],
    )
    .await;
    let a = node(&db, "one", 9).await;
    let b = node(&db, "retired", 4).await;
    let c = node(&db, "new", 2).await;
    let relay = node(&db, "relay", 10).await;
    let exit = node(&db, "exit", 6).await;
    let unrelated = node(&db, "unrelated", 20).await;
    Migrator::up(&db, None).await.unwrap();
    let hops = group(&db, "hop group", &[relay, exit]).await;
    exec(
        &db,
        "UPDATE node_group SET role='egress' WHERE id=?",
        vec![hops.into()],
    )
    .await;
    let group_id = group(&db, "pool", &[a, b]).await;
    route(
        &db,
        workspace,
        group_id,
        None,
        "one_to_one",
        "18105",
        &[relay, exit],
    )
    .await;
    let members = NodeGroupService::new(db.clone());
    let member = |node_id| NodeGroupMemberDto {
        group_id,
        node_id,
        weight: 100,
        priority: 0,
        is_backup: false,
    };
    let req = || NodeGroupMembersRequest {
        members: vec![member(c), member(a)],
    };
    members.replace_members(group_id, req()).await.unwrap();
    let expected = [
        (a, 10),
        (b, 5),
        (c, 3),
        (relay, 11),
        (exit, 7),
        (unrelated, 20),
    ];
    assert_versions(&db, &expected).await;
    members.replace_members(group_id, req()).await.unwrap();
    assert_versions(&db, &expected).await;
    members.remove_member(group_id, a).await.unwrap();
    assert_versions(
        &db,
        &[
            (a, 11),
            (b, 5),
            (c, 4),
            (relay, 12),
            (exit, 8),
            (unrelated, 20),
        ],
    )
    .await;
    members.add_member(group_id, member(b)).await.unwrap();
    assert_versions(
        &db,
        &[
            (a, 11),
            (b, 6),
            (c, 5),
            (relay, 13),
            (exit, 9),
            (unrelated, 20),
        ],
    )
    .await;
}

#[tokio::test]
async fn deleting_a_pinned_node_cannot_silently_enable_every_group_ingress() {
    use relvo_panel_core::error::ErrorCode;
    use relvo_panel_core::services::node::NodeService;
    let db = database_through(16).await;
    let workspace = Uuid::new_v4();
    exec(
        &db,
        "INSERT INTO workspace (id, kind, name, status) VALUES (?, 'team', 'pin', 'active')",
        vec![workspace.into()],
    )
    .await;
    let pin = node(&db, "pinned", 7).await;
    let other = node(&db, "unrelated group member", 11).await;
    let receiver = node(&db, "exit", 2).await;
    Migrator::up(&db, None).await.unwrap();
    let hops = group(&db, "hop group", &[receiver]).await;
    exec(
        &db,
        "UPDATE node_group SET role='egress' WHERE id=?",
        vec![hops.into()],
    )
    .await;
    let gid = group(&db, "pool", &[pin, other]).await;
    route(
        &db,
        workspace,
        gid,
        Some(pin),
        "one_to_one",
        "18104",
        &[receiver],
    )
    .await;
    let groups = NodeGroupService::new(db.clone());
    assert_eq!(
        groups.remove_member(gid, pin).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(groups.list_members(gid).await.unwrap().len(), 2);
    let nodes = NodeService::new(db.clone(), "example.test");
    assert_eq!(
        nodes.delete_node(pin).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT pinned_ingress_node_id FROM route WHERE workspace_id = ?",
            [workspace.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.try_get::<Uuid>("", "pinned_ingress_node_id").unwrap(),
        pin
    );
    exec(
        &db,
        "DELETE FROM route WHERE workspace_id = ?",
        vec![workspace.into()],
    )
    .await;
    groups.remove_member(gid, pin).await.unwrap();
    nodes
        .delete_node(pin)
        .await
        .expect("once a deliberate route edit removed the reference, deletion resumes");
}
