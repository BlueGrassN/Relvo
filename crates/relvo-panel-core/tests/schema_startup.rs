//! Startup may initialize an empty database. Verification never creates objects.
use relvo_panel_core::migration::{Migrator, Schema};
use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement,
};
use sea_orm_migration::MigratorTrait;

async fn sqlite() -> DatabaseConnection {
    let mut options = ConnectOptions::new("sqlite::memory:");
    options.max_connections(1).sqlx_logging(false);
    Database::connect(options).await.unwrap()
}

#[derive(Debug, Default, PartialEq)]
struct StoredSchema {
    objects: Vec<(String, Option<String>)>,
    history: Vec<(String, i64)>,
}

// Ordinary migration status helpers can create a history table. Inspect
// SQLite directly so the assertion itself cannot change a damaged database.
async fn stored(db: &DatabaseConnection) -> StoredSchema {
    let objects: Vec<_> = db
        .query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT name, sql FROM main.sqlite_schema ORDER BY type, name",
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| {
            (
                row.try_get_by_index(0).unwrap(),
                row.try_get_by_index(1).unwrap(),
            )
        })
        .collect();
    let history = if objects.iter().any(|(name, _)| name == "seaql_migrations") {
        db.query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT version, applied_at FROM seaql_migrations ORDER BY version",
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| {
            (
                row.try_get_by_index(0).unwrap(),
                row.try_get_by_index(1).unwrap(),
            )
        })
        .collect()
    } else {
        Vec::new()
    };
    StoredSchema { objects, history }
}

async fn reject_unchanged(db: &DatabaseConnection, case: &str) {
    let schema = Schema::new(Migrator);
    let before = stored(db).await;
    assert!(schema.verify(db).await.is_err(), "verify accepted {case}");
    assert_eq!(stored(db).await, before, "verify changed {case}");
    assert!(schema.open(db).await.is_err(), "open accepted {case}");
    assert_eq!(stored(db).await, before, "open changed {case}");
}

#[tokio::test]
async fn empty_database_requires_open_and_restart_needs_no_writes() {
    let db = sqlite().await;
    let schema = Schema::new(Migrator);
    assert!(schema.verify(&db).await.is_err());
    assert_eq!(stored(&db).await, StoredSchema::default());

    schema.open(&db).await.expect("fresh initialization");
    let before = stored(&db).await;
    assert_eq!(before.history.len(), Migrator::migrations().len());
    db.execute_unprepared(
        "INSERT INTO agent_control (id, host, port) VALUES (1, 'example.org', 443)",
    )
    .await
    .unwrap();
    db.execute_unprepared("PRAGMA query_only = ON")
        .await
        .unwrap();
    schema.verify(&db).await.expect("read-only verification");
    Schema::new(Migrator)
        .open(&db)
        .await
        .expect("read-only restart");
    assert_eq!(stored(&db).await, before);
    let host: String = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT host FROM agent_control WHERE id = 1",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index(0)
        .unwrap();
    assert_eq!(host, "example.org");
}

#[tokio::test]
async fn nonempty_database_without_history_is_not_a_fresh_installation() {
    for statement in [
        "CREATE TABLE unrelated (id INTEGER PRIMARY KEY)",
        "CREATE VIEW existing AS SELECT 1 AS id",
    ] {
        let db = sqlite().await;
        db.execute_unprepared(statement).await.unwrap();
        reject_unchanged(&db, statement).await;
    }
    let db = sqlite().await;
    Migrator::install(&db).await.unwrap();
    reject_unchanged(&db, "empty history table").await;
}

#[tokio::test]
async fn incomplete_history_never_runs_remaining_migrations() {
    let db = sqlite().await;
    Migrator::up(&db, Some(1)).await.unwrap();
    let before = stored(&db).await;
    assert_eq!(before.history.len(), 1);
    assert!(
        !before
            .objects
            .iter()
            .any(|(name, _)| name == "agent_control")
    );
    reject_unchanged(&db, "only the first migration").await;
}

#[tokio::test]
async fn history_and_physical_schema_must_both_match() {
    for change in [
        "DROP TABLE seaql_migrations",
        "DELETE FROM seaql_migrations",
        "DELETE FROM seaql_migrations WHERE version = 'm0049_agent_control'",
        "INSERT INTO seaql_migrations (version, applied_at) VALUES ('m9999_unknown', 1)",
        "DROP TABLE agent_control",
        "ALTER TABLE agent_control DROP COLUMN host",
        "ALTER TABLE system_meta ADD COLUMN legacy_epoch INTEGER NOT NULL DEFAULT 0",
        "DROP INDEX ix_quota_grant_workspace_id",
    ] {
        let db = sqlite().await;
        Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared(change).await.unwrap();
        reject_unchanged(&db, change).await;
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL); creates an isolated schema"]
async fn postgres_restart_rejects_missing_index_without_rebuilding_it() {
    use futures_util::FutureExt;
    use uuid::Uuid;

    let url = std::env::var("RELVO_TEST_POSTGRES_URL").expect("explicit disposable PostgreSQL URL");
    let admin = Database::connect(&url).await.unwrap();
    let name = format!("startup_{}", Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {name}"))
        .await
        .unwrap();
    let result = std::panic::AssertUnwindSafe(async {
        let mut options = ConnectOptions::new(url);
        options.set_schema_search_path(name.clone()).max_connections(2);
        let db = Database::connect(options).await.unwrap();
        let schema = Schema::new(Migrator);
        assert!(schema.verify(&db).await.is_err());
        schema.open(&db).await.expect("initialize PostgreSQL");
        schema.verify(&db).await.expect("verify PostgreSQL");
        schema.open(&db).await.expect("restart PostgreSQL");
        for (change, undo, detail) in [
            ("CREATE UNIQUE INDEX one_active_per_workspace ON route(workspace_id) WHERE lifecycle_state='active'",
             "DROP INDEX one_active_per_workspace", "UNIQUE"),
            ("CREATE UNIQUE INDEX host_folded ON agent_control(lower(host))",
             "DROP INDEX host_folded", "UNIQUE"),
            (r#"CREATE UNIQUE INDEX host_posix ON agent_control(host COLLATE "C")"#,
             "DROP INDEX host_posix", "UNIQUE"),
            ("ALTER TABLE agent_control ALTER COLUMN port TYPE bigint",
             "ALTER TABLE agent_control ALTER COLUMN port TYPE integer", "port"),
            ("ALTER TABLE system_meta ALTER COLUMN updated_at DROP DEFAULT",
             "ALTER TABLE system_meta ALTER COLUMN updated_at SET DEFAULT now()", "updated_at"),
            ("ALTER TABLE agent_control DROP CONSTRAINT ck_agent_control_singleton",
             "ALTER TABLE agent_control ADD CONSTRAINT ck_agent_control_singleton CHECK(id = 1)", "CHECK"),
            ("ALTER TABLE workspace_member DROP CONSTRAINT fk_workspace_member_user_id",
             r#"ALTER TABLE workspace_member ADD CONSTRAINT fk_workspace_member_user_id FOREIGN KEY(user_id) REFERENCES "user"(id) ON UPDATE CASCADE ON DELETE CASCADE"#, "foreign keys"),
            ("ALTER TABLE workspace DROP CONSTRAINT workspace_external_ref_key",
             "ALTER TABLE workspace ADD UNIQUE(external_ref)", "UNIQUE"),
        ] {
            db.execute_unprepared(change).await.unwrap();
            let err = schema.verify(&db).await.unwrap_err().to_string();
            assert!(err.contains(detail), "{err}");
            db.execute_unprepared(undo).await.unwrap();
            schema.verify(&db).await.unwrap();
        }
        db.execute_unprepared("DROP INDEX ix_quota_grant_workspace_id").await.unwrap();
        assert!(schema.verify(&db).await.is_err());
        assert!(schema.open(&db).await.is_err());
        assert!(db.query_one_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'ix_quota_grant_workspace_id'",
        )).await.unwrap().is_none());
        db.close().await.unwrap();
    }).catch_unwind().await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {name} CASCADE"))
        .await
        .unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

#[tokio::test]
async fn review_verify_requires_singleton_check() {
    let db = sqlite().await;
    let schema = Schema::new(Migrator);
    schema.open(&db).await.unwrap();
    db.execute_unprepared("DROP TABLE agent_control")
        .await
        .unwrap();
    db.execute_unprepared("CREATE TABLE agent_control (id int4 NOT NULL PRIMARY KEY, host varchar NOT NULL, port int4 NOT NULL)").await.unwrap();
    db.execute_unprepared("INSERT INTO agent_control(id,host,port) VALUES(2,'example.org',443)")
        .await
        .unwrap();
    reject_unchanged(&db, "missing singleton CHECK").await;
}

#[tokio::test]
async fn sqlite_checks_constraints_even_with_matching_names_history_and_indexes() {
    for (table, old, new, detail) in [
        ("agent_control", "= 1", ">= 1", "CHECK"),
        ("workspace", "unique", "", "UNIQUE"),
        (
            "workspace_member",
            "on delete cascade",
            "on delete restrict",
            "foreign keys",
        ),
        (
            "system_meta",
            "current_timestamp",
            "'2000-01-01'",
            "updated_at",
        ),
    ] {
        let db = sqlite().await;
        let schema = Schema::new(Migrator);
        schema.open(&db).await.unwrap();
        let before = stored(&db).await;
        let ddl = before
            .objects
            .iter()
            .find(|(name, _)| name == table)
            .and_then(|(_, sql)| sql.as_ref())
            .unwrap()
            .to_ascii_lowercase();
        let changed = ddl.replacen(old, new, 1);
        assert_ne!(changed, ddl);
        db.execute_unprepared(&format!("DROP TABLE {table}"))
            .await
            .unwrap();
        db.execute_unprepared(&changed).await.unwrap();
        if table == "workspace_member" {
            db.execute_unprepared(
                "CREATE INDEX ix_workspace_member_user_id ON workspace_member (user_id)",
            )
            .await
            .unwrap();
        }
        let err = schema.verify(&db).await.unwrap_err().to_string();
        assert!(err.contains(detail), "{err}");
        reject_unchanged(&db, detail).await;
        if table == "workspace" {
            db.execute_unprepared("CREATE UNIQUE INDEX custom_ref ON workspace(external_ref)")
                .await
                .unwrap();
            schema
                .verify(&db)
                .await
                .expect("equivalent generated index name");
        }
    }
}

#[tokio::test]
async fn check_unique_expressions_on_owned_tables_only() {
    let db = sqlite().await;
    let schema = Schema::new(Migrator);
    schema.open(&db).await.unwrap();
    db.execute_unprepared("CREATE TABLE extension_table (code text)")
        .await
        .unwrap();
    db.execute_unprepared("CREATE UNIQUE INDEX extension_unique ON extension_table(lower(code))")
        .await
        .unwrap();
    db.execute_unprepared("CREATE INDEX optional_expression ON agent_control(lower(host))")
        .await
        .unwrap();
    schema
        .verify(&db)
        .await
        .expect("unrelated uniqueness and additional query indexes");
    db.execute_unprepared("CREATE UNIQUE INDEX host_folded ON agent_control(lower(host))")
        .await
        .unwrap();
    reject_unchanged(&db, "an unexpected expression UNIQUE index").await;
}

#[tokio::test]
async fn reaudit_unique_collation_must_match() {
    let db = sqlite().await;
    let schema = Schema::new(Migrator);
    schema.open(&db).await.unwrap();
    db.execute_unprepared("DROP INDEX uq_route_workspace_external_ref")
        .await
        .unwrap();
    db.execute_unprepared("CREATE UNIQUE INDEX uq_route_workspace_external_ref ON route(workspace_id, external_ref COLLATE NOCASE)").await.unwrap();
    reject_unchanged(&db, "a different unique index collation").await;
}

#[tokio::test]
async fn reaudit_no_unexpected_conditional_unique_constraint() {
    let db = sqlite().await;
    let schema = Schema::new(Migrator);
    schema.open(&db).await.unwrap();
    db.execute_unprepared("CREATE UNIQUE INDEX only_one_active ON route(workspace_id) WHERE lifecycle_state = 'active'").await.unwrap();
    reject_unchanged(&db, "partial uniqueness on active routes").await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL); creates an isolated schema"]
async fn reaudit_postgres_rejects_one_character_control_host() {
    use futures_util::FutureExt;
    use uuid::Uuid;

    let url = std::env::var("RELVO_TEST_POSTGRES_URL").expect("explicit disposable PostgreSQL URL");
    let admin = Database::connect(&url).await.unwrap();
    let name = format!("startup_{}", Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {name}"))
        .await
        .unwrap();
    let result = std::panic::AssertUnwindSafe(async {
        let mut options = ConnectOptions::new(url);
        options
            .set_schema_search_path(name.clone())
            .max_connections(2);
        let db = Database::connect(options).await.unwrap();
        let schema = Schema::new(Migrator);
        assert!(schema.verify(&db).await.is_err());
        schema.open(&db).await.expect("initialize PostgreSQL");
        schema.verify(&db).await.expect("verify PostgreSQL");
        schema.open(&db).await.expect("restart PostgreSQL");
        db.execute_unprepared("ALTER TABLE agent_control ALTER COLUMN host TYPE varchar(1)")
            .await
            .unwrap();
        let verify = schema.verify(&db).await;
        let open = schema.open(&db).await;
        assert!(
            db.execute_unprepared(
                "INSERT INTO agent_control (id,host,port) VALUES (1,'panel.example.org',9443)"
            )
            .await
            .is_err()
        );
        assert!(
            verify.is_err() && open.is_err(),
            "accepted varchar(1): verify={verify:?} open={open:?}"
        );
        db.close().await.unwrap();
    })
    .catch_unwind()
    .await;
    admin
        .execute_unprepared(&format!("DROP SCHEMA {name} CASCADE"))
        .await
        .unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}

#[tokio::test]
async fn exact_v020_predecessor_is_verified_then_upgraded_additively() {
    use relvo_panel_core::migration::{MigratorV020, community_schema};
    let db = sqlite().await;
    MigratorV020::up(&db, None).await.unwrap();
    db.execute_unprepared(
        "INSERT INTO agent_control (id, host, port) VALUES (1, 'example.org', 443)",
    )
    .await
    .unwrap();
    let old = stored(&db).await;
    let schema = community_schema();
    let migrations = schema.verify_compatible(&db).await.unwrap();
    assert_eq!(
        migrations.last().map(String::as_str),
        Some("m0049_agent_control")
    );
    assert_eq!(stored(&db).await, old);
    schema.open(&db).await.unwrap();
    let upgraded = stored(&db).await;
    assert_eq!(upgraded.history.len(), old.history.len() + 1);
    assert!(
        upgraded
            .objects
            .iter()
            .any(|(name, _)| name == "alert_outbox")
    );
    let host: String = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT host FROM agent_control WHERE id = 1",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get_by_index(0)
        .unwrap();
    assert_eq!(host, "example.org");
    schema.open(&db).await.unwrap();
    assert_eq!(stored(&db).await, upgraded);
    schema.verify(&db).await.unwrap();
}

#[tokio::test]
async fn predecessor_upgrade_rejects_corrupted_v020_schema_without_writes() {
    use relvo_panel_core::migration::{MigratorV020, community_schema};
    let db = sqlite().await;
    MigratorV020::up(&db, None).await.unwrap();
    db.execute_unprepared("DROP INDEX ix_quota_grant_workspace_id")
        .await
        .unwrap();
    let before = stored(&db).await;
    let schema = community_schema();
    assert!(schema.verify_compatible(&db).await.is_err());
    assert!(schema.open(&db).await.is_err());
    assert_eq!(stored(&db).await, before);
}
