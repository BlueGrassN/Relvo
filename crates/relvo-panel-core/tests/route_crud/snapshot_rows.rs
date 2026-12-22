//! A bad row must not prevent the rest of a snapshot from being
//! validated and published on the same database transaction.
use super::*;
use relvo_panel_core::entity::{route, user, workspace_member};
use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
use sea_orm::{ColumnTrait, DbBackend, QueryFilter, sea_query::Expr};
use std::sync::atomic::{AtomicUsize, Ordering};

async fn add_member(db: &DatabaseConnection, workspace: Uuid, id: Uuid) {
    user::ActiveModel {
        id: Set(id),
        email: Set(format!("{id}@example.org")),
        role: Set("user".to_owned()),
        password_hash: Set(String::new()),
        tg_chat_id: Set(String::new()),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
    workspace_member::ActiveModel {
        workspace_id: Set(workspace),
        user_id: Set(id),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn check_member_batches(
    db: &DatabaseConnection,
    source: &DbSnapshotSource,
    node: Uuid,
    seed: &route::Model,
) {
    let mut expected = std::collections::HashMap::new();
    let workspace_id = |port: u32| Uuid::from_u128(u128::from(port));
    let owner = |port: u32| Uuid::from_u128(u128::from(1 + port % 2));
    // Cross the 512-route boundary. Keep each fixture insert small enough
    // for SQLite builds limited to 999 bound parameters.
    for ports in (18_103..18_616).collect::<Vec<_>>().chunks(24) {
        workspace::Entity::insert_many(ports.iter().map(|&port| workspace::ActiveModel {
            id: Set(workspace_id(port)),
            kind: Set("team".to_owned()),
            name: Set(format!("owner-{port}")),
            status: Set("active".to_owned()),
            ..Default::default()
        }))
        .exec_without_returning(db)
        .await
        .unwrap();
        workspace_member::Entity::insert_many(ports.iter().map(|&port| {
            workspace_member::ActiveModel {
                workspace_id: Set(workspace_id(port)),
                user_id: Set(owner(port)),
            }
        }))
        .exec_without_returning(db)
        .await
        .unwrap();
        route::Entity::insert_many(ports.iter().map(|&port| {
            let mut row = seed.clone();
            row.id = Uuid::new_v4();
            row.workspace_id = workspace_id(port);
            row.matcher_value = port.to_string();
            row.guard_policy_json.listen_port_start = port;
            row.guard_policy_json.listen_port_end = port;
            expected.insert(row.id.to_string(), owner(port).to_string());
            route::ActiveModel::from(row)
        }))
        .exec_without_returning(db)
        .await
        .unwrap();
    }
    let view = source
        .project(node, "current", true)
        .await
        .unwrap()
        .snapshot;
    assert_eq!(view.rules.len(), 516);
    for rule in view.rules {
        if let Some(user) = expected.remove(&rule.rule_id) {
            assert_eq!(rule.user_id, user);
        }
    }
    assert!(expected.is_empty());
}

#[derive(Default)]
struct Reads {
    owners: AtomicUsize,
    compact: AtomicUsize,
    ordinary: AtomicUsize,
}

impl Reads {
    fn measure(db: &DatabaseConnection) -> (DbSnapshotSource, Arc<Self>) {
        let mut measured = db.clone();
        let reads = Arc::new(Self::default());
        let counter = reads.clone();
        measured.set_metric_callback(move |info| {
            let sql = &info.statement.sql;
            if sql.contains(" FROM \"workspace_member\"") {
                counter.owners.fetch_add(1, Ordering::Relaxed);
            } else if sql.contains("END AS limits FROM route") {
                counter.compact.fetch_add(1, Ordering::Relaxed);
            } else if sql.contains(" FROM \"route\"") && sql.contains("guard_policy_json") {
                counter.ordinary.fetch_add(1, Ordering::Relaxed);
            }
        });
        (DbSnapshotSource::new(measured, "current"), reads)
    }

    fn assert_load(&self, db: &DatabaseConnection, malformed: bool) {
        let sqlite = db.get_database_backend() == DbBackend::Sqlite;
        assert_eq!(self.owners.swap(0, Ordering::Relaxed), 1);
        assert_eq!(self.compact.swap(0, Ordering::Relaxed), usize::from(sqlite));
        assert_eq!(
            self.ordinary.swap(0, Ordering::Relaxed),
            usize::from(!sqlite || malformed)
        );
    }
}

async fn sqlite_scalar_fallback(
    db: &DatabaseConnection,
    source: &DbSnapshotSource,
    reads: &Reads,
    node: Uuid,
    row: &route::Model,
) {
    // SQLite permits non-text even for a required TEXT field. A binary scalar
    // must never abort json_array or make an unrelated rule disappear.
    for valid in [false, true] {
        let value = if valid {
            Expr::val("Ω \0 測試 \"commas,\",")
        } else {
            Expr::val(vec![0xff_u8])
        };
        let changed = route::Entity::update_many()
            .col_expr(route::Column::Remark, value)
            .col_expr(
                route::Column::TrafficUsedBytes,
                Expr::val(9_223_372_036_854_775_000_i64),
            )
            .filter(route::Column::Id.eq(row.id))
            .exec(db)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected, 1);
        let view = source
            .project(node, "current", true)
            .await
            .unwrap()
            .snapshot;
        reads.assert_load(db, !valid);
        assert_eq!(view.rules.len(), if valid { 3 } else { 2 });
        assert_eq!(
            view.rules.iter().any(|r| r.rule_id == row.id.to_string()),
            valid
        );
    }
}

async fn exercise(db: &DatabaseConnection) {
    let (workspace, group, node) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let empty = Uuid::new_v4();
    seed_workspace(db, workspace, "projection").await;
    seed_workspace(db, empty, "no members").await;
    let first = Uuid::from_u128(1);
    add_member(db, workspace, Uuid::from_u128(2)).await;
    add_member(db, workspace, first).await;
    seed_group(db, group, "entry", "ingress").await;
    seed_node(
        db,
        node,
        "listener",
        "18100-18999",
        "",
        "entry.example:9000",
    )
    .await;
    seed_member(db, group, node).await;
    let svc = RouteService::new(db.clone());
    let mut ids = Vec::new();
    for (owner, port) in [(workspace, "18100"), (workspace, "18101"), (empty, "18102")] {
        let input = make_req(owner, group, port);
        ids.push(svc.create(&input, None).await.unwrap().id);
    }
    let (source, reads) = Reads::measure(db);
    let row = route::Entity::find_by_id(ids[1])
        .one(db)
        .await
        .unwrap()
        .unwrap();
    let guard = serde_json::to_value(&row.guard_policy_json).unwrap();
    let mut invalid = guard.clone();
    invalid["listen_port_start"] = json!(0);

    let mut previous = 0;
    for (replacement, valid) in [(None, true), (Some(invalid), false), (Some(guard), true)] {
        if let Some(value) = replacement {
            let changed = route::Entity::update_many()
                .col_expr(route::Column::GuardPolicyJson, Expr::val(value))
                .filter(route::Column::Id.eq(ids[1]))
                .exec(db)
                .await
                .unwrap();
            assert_eq!(changed.rows_affected, 1);
        }
        let view = source
            .project(node, "current", true)
            .await
            .unwrap()
            .snapshot;
        reads.assert_load(db, !valid);
        let mut expected = vec![
            (ids[0].to_string(), first.to_string()),
            (ids[2].to_string(), String::new()),
        ];
        if valid {
            expected.push((ids[1].to_string(), first.to_string()));
        }
        expected.sort();
        assert_eq!(
            view.rules
                .iter()
                .map(|r| (r.rule_id.clone(), r.user_id.clone()))
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            view.egress_policies
                .iter()
                .map(|r| &r.rule_id)
                .collect::<Vec<_>>(),
            expected.iter().map(|(id, _)| id).collect::<Vec<_>>()
        );
        assert!(view.config_version > previous);
        assert!(view.rules.iter().all(|r| r.version == view.config_version));
        assert!(
            view.egress_policies
                .iter()
                .all(|p| p.version == view.config_version)
        );
        previous = view.config_version;
    }
    if db.get_database_backend() == DbBackend::Sqlite {
        sqlite_scalar_fallback(db, &source, &reads, node, &row).await;
    }
    check_member_batches(db, &source, node, &row).await;
    assert_eq!(reads.owners.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn sqlite_isolates_bad_row_and_restores_the_signed_view() {
    let db = connect_sqlite("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    exercise(&db).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database in RELVO_TEST_POSTGRES_URL"]
async fn postgres_isolates_bad_row_and_restores_the_signed_view() {
    ingress_ports::postgres(async |db| exercise(db).await).await;
}
