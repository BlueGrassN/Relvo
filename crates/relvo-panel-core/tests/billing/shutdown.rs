//! Hold the only connection to force shutdown between dequeue and commit.
//! No sleep or scheduler assumption decides whether a write is in progress.
use std::time::Duration;

use sea_orm::{ConnectOptions, Database, DatabaseTransaction, TransactionTrait};
use tokio::sync::oneshot::error::TryRecvError;
use tokio::time::{Instant, timeout};

use super::*;

const BUDGET: Duration = Duration::from_secs(3);
const SHORT: Duration = Duration::from_millis(30);

async fn blocked(f: &Fixture) -> (BillingService, DatabaseTransaction) {
    let mut options = ConnectOptions::new(f.sqlite.as_ref().unwrap().url());
    options.max_connections(1);
    let db = Database::connect(options).await.unwrap();
    let held = db.begin().await.unwrap();
    let svc = BillingService::with_parts(
        db,
        QueueConfig {
            flush_interval: Duration::from_millis(2),
            ..QueueConfig::default()
        },
        None,
        None,
    );
    (svc, held)
}

fn report(f: &Fixture, seq: i64) -> IngestBatch {
    batch(f.node, seq, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)])
}

async fn wait_until_dequeued(svc: &BillingService) {
    timeout(BUDGET, async {
        while svc.pending_count() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stop_waits_for_active_periodic_write_then_settles_queued_batch() {
    let f = fixture().await;
    let (svc, held) = blocked(&f).await;
    let mut first = svc.enqueue(f.node, report(&f, 1)).await.unwrap();
    let worker = svc.spawn_flusher();
    let finished = worker.abort_handle();
    wait_until_dequeued(&svc).await;
    let second = svc.enqueue(f.node, report(&f, 2)).await.unwrap();
    let shutdown = svc.shutdown_flusher(Some(worker), Instant::now() + BUDGET);
    tokio::pin!(shutdown);
    assert!(timeout(SHORT, &mut shutdown).await.is_err());
    assert_eq!(first.try_recv().unwrap_err(), TryRecvError::Empty);
    assert!(svc.enqueue(f.node, report(&f, 3)).await.is_err());
    assert_eq!(svc.pending_count(), 1);
    held.rollback().await.unwrap();
    assert_eq!(shutdown.await.unwrap(), 1);
    assert!(finished.is_finished());
    assert_eq!(first.await.unwrap().unwrap().seq_id, 1);
    assert_eq!(second.await.unwrap().unwrap().seq_id, 2);
    assert_eq!(route_used(&f.db, f.route).await, 200);
    assert_eq!(svc.shutdown_and_drain(BUDGET).await.unwrap(), 0);
}

#[tokio::test]
async fn cancelled_request_cannot_drop_its_write_or_dequeue_behind_an_active_one() {
    let f = fixture().await;
    let (svc, held) = blocked(&f).await;
    let first = svc.enqueue(f.node, report(&f, 1)).await.unwrap();
    let request = tokio::spawn({
        let svc = svc.clone();
        async move { svc.flush_pending().await }
    });
    wait_until_dequeued(&svc).await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    let second = svc.enqueue(f.node, report(&f, 2)).await.unwrap();
    assert!(timeout(SHORT, svc.flush_pending()).await.is_err());
    assert_eq!(svc.pending_count(), 1);
    let drain = svc.shutdown_and_drain(BUDGET);
    tokio::pin!(drain);
    assert!(timeout(SHORT, &mut drain).await.is_err());
    held.rollback().await.unwrap();
    assert_eq!(drain.await.unwrap(), 1);
    assert_eq!(first.await.unwrap().unwrap().seq_id, 1);
    assert_eq!(second.await.unwrap().unwrap().seq_id, 2);
    assert_eq!(route_used(&f.db, f.route).await, 200);
}

#[tokio::test]
async fn deadline_fails_queued_replies_but_retains_in_flight_commit_outcome() {
    let f = fixture().await;
    let (svc, held) = blocked(&f).await;
    let first = svc.enqueue(f.node, report(&f, 1)).await.unwrap();
    let worker = svc.spawn_flusher();
    let finished = worker.abort_handle();
    wait_until_dequeued(&svc).await;
    let second = svc.enqueue(f.node, report(&f, 2)).await.unwrap();
    let err = timeout(
        BUDGET,
        svc.shutdown_flusher(Some(worker), Instant::now() + SHORT),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(err.message.contains("deadline"));
    assert!(
        second
            .await
            .unwrap()
            .unwrap_err()
            .message
            .contains("deadline")
    );
    held.rollback().await.unwrap();
    assert_eq!(
        timeout(BUDGET, first)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .seq_id,
        1
    );
    timeout(BUDGET, async {
        while !finished.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(svc.shutdown_and_drain(BUDGET).await.is_err());
    assert_eq!(route_used(&f.db, f.route).await, 100);
}

#[tokio::test]
async fn concurrent_shutdown_callers_observe_a_failed_request_flush() {
    let f = fixture().await;
    // This fixture's private DB deliberately rejects the write.
    exec(&f.db, "CREATE TRIGGER reject_batch BEFORE INSERT ON traffic_batch BEGIN SELECT RAISE(ABORT, 'fixture'); END", vec![]).await;
    let (svc, held) = blocked(&f).await;
    let first = svc.enqueue(f.node, report(&f, 1)).await.unwrap();
    let request = tokio::spawn({
        let svc = svc.clone();
        async move { svc.flush_pending().await }
    });
    wait_until_dequeued(&svc).await;
    svc.begin_shutdown();
    let (a, b, release) = tokio::join!(
        svc.shutdown_and_drain(BUDGET),
        svc.shutdown_and_drain(BUDGET),
        held.rollback(),
    );
    release.unwrap();
    assert!(a.is_err() && b.is_err());
    assert!(request.await.unwrap().is_err());
    assert!(first.await.unwrap().is_err());
    assert_eq!(route_used(&f.db, f.route).await, 0);
}

#[tokio::test]
async fn disconnected_page_drains_between_live_reports_and_can_be_replayed() {
    let f = fixture().await;
    let (svc, held) = blocked(&f).await;
    let first = svc.enqueue(f.node, report(&f, 1)).await.unwrap();
    let writer = tokio::spawn({
        let svc = svc.clone();
        async move { svc.flush_pending().await }
    });
    wait_until_dequeued(&svc).await;
    let page = relvo_proto::v1::TrafficBatchPage {
        reports: vec![replay::report(&f, 2), replay::report(&f, 3)],
    };
    // The only connection is held above, so the page can enter the queue
    // but cannot commit or obtain a receipt before this waiter is dropped.
    assert!(
        timeout(SHORT, svc.ingest_page(f.node, &page))
            .await
            .is_err()
    );
    assert_eq!(svc.pending_count(), 1);
    let last = svc.enqueue(f.node, report(&f, 4)).await.unwrap();
    svc.begin_shutdown();
    let retry = svc.ingest_page(f.node, &page).await.unwrap_err();
    assert_eq!(retry.code, ErrorCode::RateLimited);
    held.rollback().await.unwrap();
    assert_eq!(svc.shutdown_and_drain(BUDGET).await.unwrap(), 2);
    assert_eq!(writer.await.unwrap().unwrap(), 1);
    assert_eq!(first.await.unwrap().unwrap().seq_id, 1);
    assert_eq!(last.await.unwrap().unwrap().seq_id, 4);
    assert_eq!(route_used(&f.db, f.route).await, 206);
    let ack = f.svc.ingest_page(f.node, &page).await.unwrap();
    assert_eq!((ack.seq_id, ack.accepted_items), (2, 2));
    assert_eq!(route_used(&f.db, f.route).await, 206);
}
