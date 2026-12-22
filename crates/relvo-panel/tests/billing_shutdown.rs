//! Exercise billing isolation and shutdown with real panel instances and SQLite.
#![forbid(unsafe_code)]
#[path = "common/mod.rs"]
mod common;
#[path = "../src/serve/shutdown.rs"]
mod shutdown;

use std::sync::Arc;
use std::time::Duration;

use relvo_panel::{assemble, serve};
use relvo_panel_core::services::billing::{BillingService, IngestBatch};
use sea_orm::{ConnectOptions, Database, TransactionTrait};
use tokio::time::{Instant, timeout};

#[tokio::test]
async fn community_deadline_is_an_error_and_does_not_cancel_an_active_receipt() {
    let dir = common::temp_dir("billing-drain");
    let url = common::db_url(&dir.path);
    let mut panel = assemble::assemble(&url, "/panel", "localhost", &[], &dir.path)
        .await
        .unwrap();
    let node = common::uid(2);
    common::seed_node(
        &panel.state.db,
        node,
        "billing",
        "pk",
        "nic_bidir_rx_plus_tx",
        "alert",
        None,
        "UTC",
        "{}",
        "{}",
    )
    .await;
    let mut options = ConnectOptions::new(url);
    options.max_connections(1);
    let db = Database::connect(options).await.unwrap();
    let held = db.begin().await.unwrap();
    panel.billing = Arc::new(BillingService::new(db));
    let reply = panel
        .billing
        .enqueue(
            node,
            IngestBatch {
                node_id: node,
                seq_id: 7,
                reported_at_unix: 1_700_000_000,
                items: vec![],
            },
        )
        .await
        .unwrap();
    let (flusher, sweep) = serve::spawn_background_tasks(&panel, &panel.state);
    let pending = || tokio::spawn(std::future::pending());
    let budget = Duration::from_secs(3);
    timeout(budget, async {
        while panel.billing.pending_count() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let result = timeout(
        budget,
        shutdown::stop(
            &panel,
            flusher,
            [sweep, pending(), pending(), pending()],
            Instant::now() + Duration::from_millis(30),
        ),
    )
    .await
    .unwrap();
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("billing drain failed")
    );
    held.rollback().await.unwrap();
    let ack = timeout(budget, reply).await.unwrap().unwrap().unwrap();
    assert_eq!(ack.seq_id, 7);
    assert_eq!(
        common::query_i64(
            &panel.state.db,
            "SELECT COUNT(*) AS v FROM traffic_batch WHERE seq_id=7",
            vec![]
        )
        .await,
        1,
    );
}

#[tokio::test]
async fn independent_panels_keep_identical_traffic_sequences_in_their_own_databases() {
    use relvo_panel_core::hub::{TrafficSink, db::DbTrafficSink};

    let a_dir = common::temp_dir("billing-first");
    let b_dir = common::temp_dir("billing-second");
    let a = Box::pin(assemble::assemble(
        &common::db_url(&a_dir.path),
        "/panel",
        "localhost",
        &[],
        &a_dir.path,
    ))
    .await
    .unwrap();
    let b = Box::pin(assemble::assemble(
        &common::db_url(&b_dir.path),
        "/panel",
        "localhost",
        &[],
        &b_dir.path,
    ))
    .await
    .unwrap();
    let node = common::uid(2);
    for panel in [&a, &b] {
        common::seed_node(
            &panel.state.db,
            node,
            "billing",
            "pk",
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
    }
    // Construct both sinks after the second panel has started. A shared
    // process-wide queue would deliver both reports to its database.
    let first = DbTrafficSink::from_state(&a.state);
    let second = DbTrafficSink::with_service(b.billing.clone());
    let report = relvo_proto::v1::TrafficBatchReport {
        node_id: node.to_string(),
        seq_id: 7,
        reported_at_unix: 1_700_000_000,
        items: vec![],
    };
    for (sink, expected) in [(&first, [1, 0]), (&second, [1, 1]), (&first, [1, 1])] {
        let ack = sink.ingest(node, &report).await.unwrap();
        assert_eq!(ack.seq_id, 7);
        for (panel, count) in [&a, &b].into_iter().zip(expected) {
            assert_eq!(
                common::query_i64(
                    &panel.state.db,
                    "SELECT COUNT(*) AS v FROM traffic_batch WHERE seq_id=7",
                    vec![]
                )
                .await,
                count,
            );
        }
    }
}
