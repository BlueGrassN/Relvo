//! Only settled, non-quarantined old runs can bypass raw storage.
//! Their receipt retry window starts at delivery, not at measurement.
use super::*;
use chrono::Duration;
use relvo_panel_core::entity::traffic_receipt_segment as segment;

async fn seed_segments(db: &DatabaseConnection) {
    seed_base(db, id(1), id(2), id(3), id(4), id(5)).await;
    seed_grant(db, id(6), id(1), id(2), 10_000, None, None).await;
    let svc = BillingService::new(db.clone());
    let mut initial = page(&[1, 2, 5, 6, 7, 9, 10]);
    // Both fresh reports stay raw. Neither should mask unconfirmed 3,4.
    for r in &mut initial.reports[..2] {
        r.reported_at_unix = Utc::now().timestamp() - 3600;
    }
    let (add, remove) = match db.get_database_backend() {
        DbBackend::Postgres => (
            "ALTER TABLE route ADD CONSTRAINT reject_charge CHECK(traffic_used_bytes<>21)",
            "ALTER TABLE route DROP CONSTRAINT reject_charge",
        ),
        _ => (
            "CREATE TRIGGER reject_charge BEFORE UPDATE ON route WHEN NEW.traffic_used_bytes=21 BEGIN SELECT RAISE(ABORT,'reject'); END",
            "DROP TRIGGER reject_charge",
        ),
    };
    db.execute_unprepared(add).await.unwrap();
    svc.ingest_page(id(4), &initial).await.unwrap_err();
    db.execute_unprepared(remove).await.unwrap();
    assert_eq!(traffic_batch::Entity::find().count(db).await.unwrap(), 0);
    assert_eq!(segment::Entity::find().count(db).await.unwrap(), 0);
    gaps(db, &[]).await;
    assert_eq!(
        node::Entity::find_by_id(id(4))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .min_retained_seq_id,
        0
    );
    assert_eq!(grant_used(db, id(6)).await, 0);

    let ack = svc.ingest_page(id(4), &initial).await.unwrap();
    assert_eq!((ack.seq_id, ack.accepted_items), (1, 7));
    assert_eq!(traffic_batch::Entity::find().count(db).await.unwrap(), 2);
    let runs = segment::Entity::find()
        .order_by_asc(segment::Column::FirstSeqId)
        .all(db)
        .await
        .unwrap();
    assert_eq!(
        runs.iter()
            .map(|r| (r.first_seq_id, r.last_seq_id, r.receipts.len()))
            .collect::<Vec<_>>(),
        [(5, 7, 96), (9, 10, 64)]
    );
    assert_eq!(route_used(db, id(5)).await, 21);
    gaps(db, &[(1, 4), (8, 8)]).await;
}

async fn recover_segments(db: &DatabaseConnection) {
    let svc = BillingService::new(db.clone());
    let mut changed = page(&[3, 4, 6, 9]);
    changed.reports[2].items[0].raw_in += 1;
    let err = svc.ingest_page(id(4), &changed).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    let single = IngestBatch::from_proto(&changed.reports[2]).unwrap();
    assert_eq!(
        svc.ingest_and_flush(id(4), single.clone())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(route_used(db, id(5)).await, 21);
    gaps(db, &[(1, 4), (8, 8)]).await;

    let retry = page(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let ack = svc.ingest_page(id(4), &retry).await.unwrap();
    assert_eq!((ack.seq_id, ack.accepted_items), (1, 10));
    assert_eq!(grant_used(db, id(6)).await, 30);
    gaps(db, &[(1, 2), (8, 8)]).await;
    assert_eq!(segment::Entity::find().count(db).await.unwrap(), 3);
    let arrival = segment::Entity::find_by_id((id(4), 5))
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .received_at;
    let svc_cleanup = RollupService::new(db.clone());
    let (cleaned, repeated) = tokio::join!(
        svc_cleanup.run_ttl_cleanup(arrival + Duration::days(7)),
        svc.ingest_page(id(4), &retry),
    );
    assert_eq!(cleaned.unwrap().batches_deleted, 3);
    assert_eq!(repeated.unwrap().accepted_items, 10);
    gaps(db, &[]).await;
    assert_eq!(segment::Entity::find().count(db).await.unwrap(), 3);
    assert_eq!(
        svc.ingest_and_flush(id(4), single).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    svc_cleanup
        .run_ttl_cleanup(arrival + Duration::days(8))
        .await
        .unwrap();
    assert_eq!(segment::Entity::find().count(db).await.unwrap(), 0);
    assert_eq!(
        svc.ingest_page(id(4), &retry).await.unwrap().accepted_items,
        10
    );
    assert_eq!(route_used(db, id(5)).await, 30);
    assert_eq!(grant_used(db, id(6)).await, 30);
}

#[tokio::test]
async fn expired_pages_keep_exact_receipts_through_reopen_and_cleanup_sqlite() {
    let (db, files) = migrated_db().await;
    Box::pin(seed_segments(&db)).await;
    db.close().await.unwrap();
    let db = connect_sqlite(&files.url()).await.unwrap();
    Box::pin(recover_segments(&db)).await;
    db.close().await.unwrap();
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires an isolated test PostgreSQL schema"]
async fn expired_pages_keep_exact_receipts_through_restart_and_cleanup_postgres() {
    periods::postgres(async |db| {
        Migrator::up(db, None).await.unwrap();
        Box::pin(seed_segments(db)).await;
        Box::pin(recover_segments(db)).await;
    })
    .await;
}
