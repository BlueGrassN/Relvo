//! Receipt expiry, late delivery and replay across process restarts.
use super::*;
use relvo_panel_core::entity::{traffic_batch, traffic_receipt_gap as gap};
use relvo_proto::v1::TrafficBatchPage;
use sea_orm::{DbBackend, PaginatorTrait, QueryOrder};

fn page(seqs: &[u64]) -> TrafficBatchPage {
    TrafficBatchPage {
        reports: seqs
            .iter()
            .map(|seq| TrafficBatchReport {
                node_id: id(4).to_string(),
                seq_id: *seq,
                reported_at_unix: PERIOD,
                items: vec![TrafficDeltaItem {
                    rule_id: id(5).to_string(),
                    leg_role: i32::from(LegRole::Ingress),
                    raw_in: 3,
                    period_hour_unix: PERIOD,
                    ..Default::default()
                }],
            })
            .collect(),
    }
}

async fn gaps(db: &DatabaseConnection, expected: &[(i64, i64)]) {
    let actual = gap::Entity::find()
        .order_by_asc(gap::Column::FirstSeqId)
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.first_seq_id, r.last_seq_id))
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

async fn clean(db: &DatabaseConnection, expected: u64) {
    let report = RollupService::new(db.clone())
        .run_ttl_cleanup(dt(PERIOD + 8 * 86400))
        .await
        .unwrap();
    assert_eq!(
        (report.batches_deleted, report.deltas_deleted),
        (expected, expected)
    );
}

async fn first(db: &DatabaseConnection) {
    seed_base(db, id(1), id(2), id(3), id(4), id(5)).await;
    seed_grant(db, id(6), id(1), id(2), 10_000, None, None).await;
    let svc = BillingService::new(db.clone());
    svc.ingest_page(id(4), &page(&[1, 5, 8])).await.unwrap();
    let (inject, remove) = match db.get_database_backend() {
        DbBackend::Postgres => (
            "ALTER TABLE node ADD CONSTRAINT reject_gap CHECK (min_retained_seq_id<>8)",
            "ALTER TABLE node DROP CONSTRAINT reject_gap",
        ),
        _ => (
            "CREATE TRIGGER reject_gap BEFORE UPDATE ON node WHEN NEW.min_retained_seq_id=8 BEGIN SELECT RAISE(ABORT,'reject'); END",
            "DROP TRIGGER reject_gap",
        ),
    };
    db.execute_unprepared(inject).await.unwrap();
    RollupService::new(db.clone())
        .run_ttl_cleanup(dt(PERIOD + 8 * 86400))
        .await
        .unwrap_err();
    db.execute_unprepared(remove).await.unwrap();
    assert_eq!(traffic_batch::Entity::find().count(db).await.unwrap(), 3);
    gaps(db, &[]).await;
    clean(db, 3).await;
    gaps(db, &[(2, 4), (6, 7)]).await;
}

async fn late(db: &DatabaseConnection) {
    let svc = BillingService::new(db.clone());
    let replay = page(&[1, 3, 5, 6, 8]);
    for _ in 0..2 {
        let result = svc.ingest_page(id(4), &replay).await.unwrap();
        assert_eq!((result.seq_id, result.accepted_items), (1, 5));
        assert_eq!(route_used(db, id(5)).await, 15);
    }
    clean(db, 2).await;
    gaps(db, &[(2, 2), (4, 4), (7, 7)]).await;
    for _ in 0..2 {
        svc.ingest_page(id(4), &page(&[1, 2, 3, 4, 5, 6, 7, 8]))
            .await
            .unwrap();
        assert_eq!(grant_used(db, id(6)).await, 24);
        assert_eq!(route_used(db, id(5)).await, 24);
    }
    clean(db, 3).await;
    gaps(db, &[]).await;
    // Discontiguous reports on either side of a chunk boundary. A large
    // sequence jump must not allocate a bitmap or enumerate missing keys.
    let high = 5_000_000_000;
    let sparse = (9..=1_009).step_by(2).chain([high]).collect::<Vec<_>>();
    svc.ingest_page(id(4), &page(&sparse)).await.unwrap();
    clean(db, 502).await;
    assert_eq!(gap::Entity::find().count(db).await.unwrap(), 501);
    let fill = (9..=1_010).chain([high]).collect::<Vec<_>>();
    for _ in 0..2 {
        svc.ingest_page(id(4), &page(&fill)).await.unwrap();
        assert_eq!(grant_used(db, id(6)).await, 1_011 * 3);
    }
    clean(db, 501).await;
    gaps(db, &[(1_011, 4_999_999_999)]).await;
}

#[tokio::test]
async fn sparse_receipts_survive_database_reopen_sqlite() {
    let (db, files) = migrated_db().await;
    Box::pin(first(&db)).await;
    db.close().await.unwrap();
    let db = connect_sqlite(&files.url()).await.unwrap();
    Box::pin(late(&db)).await;
    db.close().await.unwrap();
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires an isolated test PostgreSQL schema"]
async fn sparse_receipts_survive_service_restart_postgres() {
    periods::postgres(async |db| {
        Migrator::up(db, None).await.unwrap();
        Box::pin(first(db)).await;
        Box::pin(late(db)).await;
    })
    .await;
}

#[path = "gaps/segments.rs"]
mod segments;
