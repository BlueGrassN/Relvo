//! Verify the ownership chain and the failure path of batched receipt writes.
use super::*;
use relvo_panel_core::entity::{traffic_batch, traffic_delta};

#[tokio::test]
async fn receipt_integrity_sqlite() {
    check(fixture().await).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL)"]
async fn receipt_integrity_postgres() {
    periods::postgres(async |db| {
        Migrator::up(db, None).await.unwrap();
        check(fixture_on(db).await).await;
    })
    .await;
}

async fn check(f: Fixture) {
    let (db, original, renamed) = (&f.db, id(314), id(315));
    retirement::extra_node(&f, original).await;
    // Keep the test node free of other identity constraints.
    exec(
        db,
        "DELETE FROM node_group_member WHERE node_id=$1",
        vec![u(original)],
    )
    .await;
    let batch_sql = "INSERT INTO traffic_batch (node_id,seq_id,reported_at,period_receipt_v1)
        VALUES ($1,77,$2,$3)";
    let values = |node| vec![u(node), tv(PERIOD), Value::from(vec![0_u8; 32])];
    let backend = db.get_database_backend();
    let unknown = db
        .execute_raw(Statement::from_sql_and_values(
            backend,
            batch_sql,
            values(renamed),
        ))
        .await
        .unwrap_err();
    assert!(matches!(
        unknown.sql_err(),
        Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_))
    ));
    exec(db, batch_sql, values(original)).await;
    let delta_sql = "INSERT INTO traffic_delta
        (node_id,seq_id,route_id,leg_role,raw_in_bytes,raw_out_bytes,wire_rx_bytes,wire_tx_bytes,
         diag_bytes,applied_multiplier_bps,applied_overhead_bps,billed_bytes)
        VALUES ($1,77,$2,'ingress',1,2,3,4,0,10000,10000,3)";
    let other = db
        .execute_raw(Statement::from_sql_and_values(
            backend,
            delta_sql,
            [u(f.node), u(f.route)],
        ))
        .await
        .unwrap_err();
    assert!(matches!(
        other.sql_err(),
        Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_))
    ));
    exec(db, delta_sql, vec![u(original), u(f.route)]).await;
    exec(
        db,
        "UPDATE node SET id=$1 WHERE id=$2",
        vec![u(renamed), u(original)],
    )
    .await;
    let batch = |n| traffic_batch::Entity::find_by_id((n, 77));
    let delta = |n| traffic_delta::Entity::find_by_id((n, 77, f.route, "ingress".to_owned()));
    assert!(batch(original).one(db).await.unwrap().is_none());
    assert!(delta(original).one(db).await.unwrap().is_none());
    assert!(batch(renamed).one(db).await.unwrap().is_some());
    assert_eq!(
        delta(renamed).one(db).await.unwrap().unwrap().billed_bytes,
        3
    );
    exec(db, "DELETE FROM node WHERE id=$1", vec![u(renamed)]).await;
    assert!(batch(renamed).one(db).await.unwrap().is_none());
    assert!(delta(renamed).one(db).await.unwrap().is_none());
    collision(&f).await;
}

async fn collision(f: &Fixture) {
    // Model a primary key collision *after* precheck, when the batch row
    // was already written. Verify that no receipt or charge leaks through.
    let make = |seq| batch(f.node, seq, vec![item(f.route, "ingress", 30, 10, 0, 0, 0)]);
    f.svc.ingest_and_flush(f.node, make(1)).await.unwrap();
    let sql = "INSERT INTO traffic_delta SELECT * FROM traffic_delta WHERE seq_id=1";
    let postgres = f.db.get_database_backend() == sea_orm::DbBackend::Postgres;
    let (create, drop) = if postgres {
        (format!("CREATE FUNCTION duplicate_key() RETURNS TRIGGER AS $$ BEGIN {sql}; RETURN NEW; END; $$ LANGUAGE plpgsql;
            CREATE TRIGGER collision BEFORE INSERT ON traffic_delta FOR EACH ROW WHEN (NEW.seq_id=2) EXECUTE FUNCTION duplicate_key()"),
            "DROP TRIGGER collision ON traffic_delta; DROP FUNCTION duplicate_key()")
    } else {
        (
            format!(
                "CREATE TRIGGER collision BEFORE INSERT ON traffic_delta WHEN NEW.seq_id=2 BEGIN {sql}; END"
            ),
            "DROP TRIGGER collision",
        )
    };
    f.db.execute_unprepared(&create).await.unwrap();
    let err = f.svc.ingest_and_flush(f.node, make(2)).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(
        traffic_batch::Entity::find_by_id((f.node, 2))
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(route_used(&f.db, f.route).await, 40);
    f.db.execute_unprepared(drop).await.unwrap();
    for _ in 0..2 {
        f.svc.ingest_and_flush(f.node, make(2)).await.unwrap();
    }
    assert_eq!(route_used(&f.db, f.route).await, 80);
}
