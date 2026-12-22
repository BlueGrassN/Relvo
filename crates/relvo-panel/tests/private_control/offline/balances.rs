//! Recompute the receipt and each UTC bucket from the sender's known
//! alternating pattern, after the panel has shut down and SQLite reopened.
use super::{NODE, RULE, Series, USER, Utc, WEEK};
use crate::common::{dt, exec, query_i64, vbi, vt, vu};
use chrono::{DateTime, Duration};
use relvo_panel_core::{
    entity::{node_traffic_rollup, traffic_batch, traffic_receipt_segment, traffic_rollup},
    services::{auth::sha256::sha256, rollup::prune::run_ttl_cleanup},
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Statement,
};

type ReplayWindow = std::ops::RangeInclusive<DateTime<Utc>>;

// Seed both sides of a previously materialized minute, then use the normal
// sweep. The subsequent replay covers that minute, but must not recreate it.
pub(super) async fn prune_first_minute(db: &DatabaseConnection, start: i64) {
    exec(
        db,
        "INSERT INTO traffic_rollup (route_id,bucket_type,bucket_start,
        raw_in_bytes,raw_out_bytes,wire_bytes,billed_bytes) VALUES (?,'minute',?,1,1,2,1)",
        vec![vu(RULE), vt(start)],
    )
    .await;
    exec(
        db,
        "INSERT INTO node_traffic_rollup (node_id,bucket_type,bucket_start,
        nic_rx_bytes,nic_tx_bytes,counted_quota_bytes) VALUES (?,'minute',?,1,1,1)",
        vec![vu(NODE), vt(start)],
    )
    .await;
    let deleted = run_ttl_cleanup(db, Utc::now()).await.unwrap();
    assert_eq!(deleted.route_rollups_deleted, 1);
    assert_eq!(deleted.node_rollups_deleted, 1);
}

fn first_retained_minute(now: DateTime<Utc>) -> i64 {
    let cutoff = now - Duration::days(7);
    let minute = cutoff.timestamp().div_euclid(60) * 60;
    if dt(minute) < cutoff {
        minute + 60
    } else {
        minute
    }
}

// Both the short and month-long samples place the retention edge inside
// one page. Its partial receipt segment records that flush's UTC clock.
// Bound it independently by the supervisor start and the final local ACK.
// Every minute whose status could change must lie wholly in this page.
fn minute_boundary(
    series: &Series,
    window: &ReplayWindow,
    edge: &traffic_receipt_segment::Model,
) -> i64 {
    let earliest = first_retained_minute(*window.start());
    let latest = first_retained_minute(*window.end());
    let page_end = series.reports.min(edge.first_seq_id + 4095);
    assert_eq!((edge.first_seq_id - 1) % 4096, 0);
    assert!(edge.last_seq_id < page_end);
    assert!(series.at(edge.first_seq_id) < earliest);
    assert!(series.at(page_end + 1) >= latest + 60);
    let first = first_retained_minute(edge.received_at);
    assert!((earliest..=latest).contains(&first));
    assert!(series.at(edge.last_seq_id + 1) >= edge.received_at.timestamp() - WEEK);
    eprintln!(
        "minute retention UTC started={} received={} finished={} first={first}",
        window.start(),
        edge.received_at,
        window.end()
    );
    first
}

fn check_digest(series: &Series, seq: i64, actual: &[u8]) {
    let mut bytes = Vec::with_capacity(104);
    bytes.extend_from_slice(b"relvo:billing:period-receipt:v1\0");
    bytes.extend_from_slice(RULE.as_bytes());
    bytes.extend_from_slice(b"ingress\0");
    let incoming = if seq % 2 == 1 { 31 } else { 7 };
    for n in [
        series.at(seq),
        incoming,
        38 - incoming,
        incoming + 2,
        40 - incoming,
        1,
    ] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    assert_eq!(
        actual,
        sha256(&bytes),
        "incorrect counters or time at sequence {seq}"
    );
}

async fn receipts(db: &DatabaseConnection, series: &Series, window: &ReplayWindow) -> (i64, i64) {
    let groups = traffic_receipt_segment::Entity::find()
        .order_by_asc(traffic_receipt_segment::Column::FirstSeqId)
        .all(db)
        .await
        .unwrap();
    let segments = groups.len();
    let first = minute_boundary(series, window, groups.last().expect("expired prefix"));
    let mut next = 1;
    for group in groups {
        assert!(window.contains(&group.received_at));
        assert_eq!(group.node_id, NODE);
        assert_eq!(group.first_seq_id, next);
        let (digests, tail) = group.receipts.as_chunks::<32>();
        assert_eq!(tail.len(), 0);
        assert!((2..=4096).contains(&digests.len()));
        for digest in digests {
            assert!(series.at(next) < group.received_at.timestamp() - WEEK);
            check_digest(series, next, digest);
            next += 1;
        }
        assert_eq!(group.last_seq_id, next - 1);
    }
    let compact = next - 1;
    assert!(compact < series.reports);
    assert_eq!(
        query_i64(
            db,
            "SELECT min_retained_seq_id AS v FROM node WHERE id=?",
            vec![vu(NODE)]
        )
        .await,
        compact
    );
    let mut seen = 0;
    loop {
        let rows = traffic_batch::Entity::find()
            .filter(traffic_batch::Column::SeqId.gt(seen))
            .order_by_asc(traffic_batch::Column::SeqId)
            .limit(4096)
            .all(db)
            .await
            .unwrap();
        if rows.is_empty() {
            break;
        }
        for row in rows {
            assert_eq!(row.node_id, NODE);
            assert_eq!(row.seq_id, next);
            assert!(row.quarantined_items.is_none());
            assert_eq!(row.reported_at.timestamp(), series.at(next));
            // A single older sample can remain raw at a page boundary.
            assert!(row.reported_at.timestamp() >= window.start().timestamp() - WEEK - 10);
            check_digest(series, next, &row.period_receipt_v1);
            seen = next;
            next += 1;
        }
    }
    assert_eq!(next, series.reports + 1);
    eprintln!(
        "checked segments={segments} compact_receipts={compact} raw_receipts={}",
        series.reports - compact
    );
    (compact, first)
}

async fn recent_rows(db: &DatabaseConnection, count: i64, compact: i64) {
    let expected = count - compact;
    for (table, n) in [
        ("traffic_batch", expected),
        ("traffic_delta", expected),
        ("traffic_receipt_gap", 0),
        ("late_traffic_delta", 0),
    ] {
        assert_eq!(
            query_i64(db, &format!("SELECT count(*) AS v FROM {table}"), vec![]).await,
            n,
            "{table}"
        );
    }
    let valid = query_i64(
        db,
        "SELECT COUNT(DISTINCT seq_id) AS v FROM traffic_delta
        WHERE node_id=? AND route_id=? AND leg_role='ingress'
        AND seq_id BETWEEN ? AND ?
        AND raw_in_bytes=CASE WHEN seq_id%2=1 THEN 31 ELSE 7 END
        AND raw_out_bytes=38-raw_in_bytes
        AND wire_rx_bytes=raw_in_bytes+2 AND wire_tx_bytes=raw_out_bytes+2
        AND applied_multiplier_bps=10000 AND applied_overhead_bps=10000
        AND billed_bytes=31 AND diag_bytes=1",
        vec![vu(NODE), vu(RULE), vbi(compact + 1), vbi(count)],
    )
    .await;
    assert_eq!(valid, expected);
}

// All intervals start and end on a minute boundary. Each pair has 38
// bytes in each direction, 42 wire bytes per direction, and two 31-byte
// ingress maxima. The node counts a separate 33-byte maximum per sample.
async fn buckets(db: &DatabaseConnection, series: &Series, first_minute: i64) {
    let end = series.at(series.reports + 1);
    let mut route_count = 0;
    let mut counts = [0; 3];
    let kinds = [("minute", 60_i64), ("hour", 3600), ("day", 86_400)];
    for ((kind, width), count) in kinds.into_iter().zip(&mut counts) {
        let routes = traffic_rollup::Entity::find()
            .filter(traffic_rollup::Column::BucketType.eq(kind))
            .order_by_asc(traffic_rollup::Column::BucketStart)
            .all(db)
            .await
            .unwrap();
        let nodes = node_traffic_rollup::Entity::find()
            .filter(node_traffic_rollup::Column::BucketType.eq(kind))
            .order_by_asc(node_traffic_rollup::Column::BucketStart)
            .all(db)
            .await
            .unwrap();
        // The entire run fits within hourly retention. Only minute buckets
        // skip an expired prefix. No holes or partial fresh minutes are valid.
        let mut start = if kind == "minute" {
            first_minute
        } else {
            series.start.div_euclid(width) * width
        };
        let expected = (end - series.start.max(start)) / 10;
        assert_eq!(routes.len(), nodes.len());
        assert!(expected > 0);
        if kind == "minute" {
            assert!(expected < series.reports);
        } else {
            assert_eq!(expected, series.reports);
        }
        *count = routes.len();
        let mut total = 0;
        for (route, node) in routes.into_iter().zip(nodes) {
            assert_eq!(route.route_id, RULE);
            assert_eq!(node.node_id, NODE);
            assert_eq!(route.bucket_start, node.bucket_start);
            assert_eq!(route.bucket_start, dt(start), "{kind} at {start}");
            let samples = (end.min(start + width) - series.start.max(start)) / 10;
            assert!(samples > 0 && samples % 2 == 0);
            assert_eq!(route.raw_in_bytes, samples * 19);
            assert_eq!(route.raw_out_bytes, samples * 19);
            assert_eq!(route.wire_bytes, samples * 42);
            assert_eq!(route.billed_bytes, samples * 31);
            assert_eq!(node.nic_rx_bytes, samples * 21);
            assert_eq!(node.nic_tx_bytes, samples * 21);
            assert_eq!(node.counted_quota_bytes, samples * 33);
            total += samples;
            start += width;
            route_count += 1;
        }
        assert_eq!(total, expected, "{kind}");
    }
    for table in ["traffic_rollup", "node_traffic_rollup"] {
        assert_eq!(
            query_i64(db, &format!("SELECT count(*) AS v FROM {table}"), vec![]).await,
            route_count
        );
    }
    let [minutes, hours, days] = counts;
    eprintln!(
        "retained route_node_minutes={minutes} route_node_hours={hours} route_node_days={days}"
    );
}

pub(super) async fn check(
    db: &DatabaseConnection,
    series: &Series,
    window: &ReplayWindow,
) -> usize {
    let count = series.reports;
    let rows = db
        .query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT amount FROM counter_changes ORDER BY rowid",
        ))
        .await
        .unwrap();
    let pages = rows.len();
    let mut seq = 0;
    for row in rows {
        assert!(seq < count);
        seq = count.min(seq + 4096);
        assert_eq!(row.try_get::<i64>("", "amount").unwrap(), seq * 31);
    }
    assert_eq!(seq, count);
    let charged = count * 31;
    assert_eq!(
        query_i64(
            db,
            "SELECT traffic_used_bytes AS v FROM route WHERE id=?",
            vec![vu(RULE)]
        )
        .await,
        charged
    );
    assert_eq!(
        query_i64(
            db,
            "SELECT used_bytes AS v FROM quota_grant WHERE workspace_id=?",
            vec![vu(USER)]
        )
        .await,
        charged
    );
    let (compact, first_minute) = receipts(db, series, window).await;
    recent_rows(db, count, compact).await;
    buckets(db, series, first_minute).await;
    eprintln!(
        "verified reports={count} raw_in={} raw_out={} charged={charged} nic={} diag={count}",
        count * 19,
        count * 19,
        count * 33
    );
    pages
}
