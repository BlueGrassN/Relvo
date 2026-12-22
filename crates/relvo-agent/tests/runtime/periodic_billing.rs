//! Producer path: named periodic entry point used by the supervisor, real on-disk
//! WAL and honest sample time. The counters are synthetic, not a packet clock.
use super::{
    LOCAL, RULE_A, TestRuntime, full_with_epoch, minimal_rule, now_unix, panel, sign_full,
    temp_dir, test_runtime_with_config,
};
use relvo_agent::runtime::RuntimeConfig;
use relvo_agent::wal::{TrafficWal, WalConfig};
use relvo_crypto::ed25519::SigningKey;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{LegRole, QuotaBudgetHint, QuotaBudgetState, TrafficBatchAck};
use std::path::Path;
use uuid::Uuid;

const H: i64 = 1_800_000_000;

fn reopen(dir: &Path, signing: &SigningKey, max_batches: usize) -> TestRuntime {
    let mut config = RuntimeConfig::new(
        Uuid::parse_str(LOCAL).unwrap(),
        signing.verifying_key(),
        dir.to_path_buf(),
    );
    config.wal_config.max_pending_batches = max_batches;
    test_runtime_with_config(signing.clone(), config)
}

async fn install(harness: &mut TestRuntime) {
    let mut full = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
}

#[tokio::test]
async fn periodic_low_flow_keeps_adjacent_hours_across_compact_restart_replay_and_ack() {
    let dir = temp_dir("billing-hours");
    let (signing, _) = panel();
    let mut before = reopen(&dir, &signing, 8);
    install(&mut before).await;
    let metrics = before.runtime.metrics_for(Uuid::parse_str(RULE_A).unwrap());
    for (instant, inbound, outbound) in [(H + 3599, 65_536, 13), (H + 3600, 98_304, 17)] {
        metrics.raw_in.add(inbound);
        metrics.raw_out.add(outbound);
        metrics.wire_rx.add(inbound + 5);
        metrics.wire_tx.add(outbound + 9);
        metrics.diag_bytes.add(2);
        let flush = before
            .runtime
            .flush_periodic_traffic(instant)
            .await
            .unwrap();
        assert!(flush.report_seq_id.is_some() && !flush.deferred && !flush.sent);
        assert_eq!(
            before
                .runtime
                .flush_periodic_traffic(instant)
                .await
                .unwrap()
                .report_seq_id,
            None
        );
    }
    let wal = before.runtime.wal();
    assert_eq!(wal.pending_count(), 2);
    let compact = before.runtime.compact_wal(H + 4201).await.unwrap();
    assert_eq!(compact.packed_slots, 1);
    assert_eq!(wal.pending_count(), 1);
    let reports = wal.pending();
    assert_eq!(reports.len(), 2);
    let seq = reports[0].seq_id;
    assert_eq!(reports[1].seq_id, seq + 1);
    assert_eq!(reports[0].reported_at_unix, H + 3599);
    assert_eq!(reports[1].reported_at_unix, H + 3600);
    assert!(reports.iter().all(|r| r.items.len() == 1));
    for (item, hour, inbound, outbound) in [
        (&reports[0].items[0], H + 3599, 65_536, 13),
        (&reports[1].items[0], H + 3600, 98_304, 17),
    ] {
        assert_eq!(
            (&*item.rule_id, &*item.user_id, item.leg_role),
            (RULE_A, "user-1", i32::from(LegRole::Ingress))
        );
        assert_eq!(
            (
                item.period_hour_unix,
                item.raw_in,
                item.raw_out,
                item.wire_rx,
                item.wire_tx,
                item.diag_bytes
            ),
            (hour, inbound, outbound, inbound + 5, outbound + 9, 2)
        );
    }
    before.runtime.shutdown_and_flush().await.unwrap();
    drop(before);

    let after = reopen(&dir, &signing, 8);
    assert_eq!(after.runtime.wal().pending(), reports);
    after.link.set_connected(true, H + 7200);
    assert_eq!(after.runtime.resend_pending().await.unwrap(), 1);
    assert!(after.runtime.wal().is_sent(seq));
    assert!(after.sink.lock().unwrap().iter().any(
        |env| matches!(&env.payload, Some(Payload::TrafficPageFrame(sent)) if sent.unpack().unwrap().reports == reports)
    ));
    let ack = |n| TrafficBatchAck {
        seq_id: seq,
        accepted_items: n,
        ..Default::default()
    };
    assert!(!after.runtime.on_traffic_ack(&ack(1)).unwrap());
    assert_eq!(after.runtime.wal().pending(), reports);
    assert!(after.runtime.on_traffic_ack(&ack(2)).unwrap());
    assert!(!after.runtime.on_traffic_ack(&ack(2)).unwrap());
    drop(after);
    let wal = TrafficWal::open(dir.join("traffic.wal"), WalConfig::default()).unwrap();
    assert_eq!(wal.pending_count(), 0);
    assert_eq!(wal.next_seq_id(), seq + 2);
}

#[tokio::test]
async fn early_deferral_and_full_wal_cannot_retag_or_repeat_prior_hour_on_retry() {
    let (signing, _) = panel();
    let mut harness = reopen(&temp_dir("billing-retry"), &signing, 1);
    install(&mut harness).await;
    harness.link.set_connected(true, H);
    let rt = &harness.runtime;
    let metrics = rt.metrics_for(Uuid::parse_str(RULE_A).unwrap());
    metrics.diag_bytes.add(1);
    let occupied = rt
        .flush_periodic_traffic(H)
        .await
        .unwrap()
        .report_seq_id
        .unwrap();

    metrics.raw_in.add(11);
    metrics.wire_tx.add(3);
    assert!(rt.flush_traffic(H + 3598, false).await.unwrap().deferred);
    metrics.raw_in.add(2);
    assert!(
        rt.on_quota_hint(&QuotaBudgetHint {
            user_id: "user-1".to_owned(),
            version: 1,
            issued_at_unix: H,
            budget_state: i32::from(QuotaBudgetState::SoftWarning),
            ..Default::default()
        })
        .accepted
    );
    assert!(rt.flush_traffic(H + 3599, false).await.is_err());
    assert!(
        rt.early_flush_pending(),
        "a failed append must not eat the hint"
    );
    assert_eq!(rt.wal().next_seq_id(), occupied + 1);
    assert!(
        rt.on_traffic_ack(&TrafficBatchAck {
            seq_id: occupied,
            accepted_items: 1,
            ..Default::default()
        })
        .unwrap()
    );

    metrics.raw_in.add(19);
    metrics.wire_tx.add(5);
    // Only the first of two reports fits. Keep the second drain and
    // the new hour for retry without recrediting the durable prefix.
    assert!(rt.flush_traffic(H + 3601, false).await.is_err());
    let [first]: [_; 1] = rt.wal().pending().try_into().unwrap();
    assert_eq!(first.seq_id, occupied + 1);
    assert_eq!(first.items.len(), 1);
    let item = &first.items[0];
    assert_eq!(
        (item.period_hour_unix, item.raw_in, item.wire_tx),
        (H + 3598, 11, 3)
    );
    assert!(
        rt.on_traffic_ack(&TrafficBatchAck {
            seq_id: first.seq_id,
            accepted_items: 1,
            ..Default::default()
        })
        .unwrap()
    );
    let latest = rt.flush_traffic(H + 3602, false).await.unwrap();
    assert_eq!(latest.report_seq_id, Some(occupied + 2));
    assert!(latest.sent && !rt.early_flush_pending());
    let [report]: [_; 1] = rt.wal().pending().try_into().unwrap();
    assert_eq!(
        report
            .items
            .iter()
            .map(|item| (item.period_hour_unix, item.raw_in, item.wire_tx))
            .collect::<Vec<_>>(),
        vec![(H + 3599, 2, 0), (H + 3601, 19, 5)]
    );
    assert_eq!(
        rt.flush_periodic_traffic(H + 3611)
            .await
            .unwrap()
            .report_seq_id,
        None
    );
}

#[test]
fn compaction_preserves_sample_time_independently_of_report_time() {
    let dir = temp_dir("billing-sample-time");
    let path = dir.join("traffic.wal");
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    let ingress = i32::from(LegRole::Ingress);
    for (time, bytes) in [(H + 3500, 7), (H + 3601, 11), (H + 7201, 13)] {
        let item = super::wal_item(RULE_A, ingress, bytes, time);
        wal.append_batch(LOCAL, vec![item], H + 7300).unwrap();
    }
    assert_eq!(wal.compact(H + 10_000).unwrap().packed_slots, 2);
    drop(wal);
    let wal = TrafficWal::open(path, WalConfig::default()).unwrap();
    assert_eq!(wal.pending_count(), 1);
    let reports = wal.pending();
    assert_eq!(reports.len(), 3);
    assert!(reports.iter().all(|r| r.reported_at_unix == H + 7300));
    assert_eq!(
        reports
            .into_iter()
            .flat_map(|r| r.items)
            .map(|item| (item.period_hour_unix, item.raw_in))
            .collect::<Vec<_>>(),
        vec![(H + 3500, 7), (H + 3601, 11), (H + 7201, 13)]
    );
}

#[test]
fn oversized_hourly_merge_keeps_original_sequences_and_can_reopen() {
    let dir = temp_dir("billing-compact-frame-bound");
    let path = dir.join("traffic.wal");
    let cfg = WalConfig {
        max_frame_len: 160,
        ..WalConfig::default()
    };
    let wal = TrafficWal::open(&path, cfg).unwrap();
    let ingress = i32::from(LegRole::Ingress);
    let mut seqs = Vec::new();
    for (time, bytes) in [(H, 11), (H + 3600, 13), (H + 7200, 17)] {
        seqs.push(
            wal.append_batch(
                LOCAL,
                vec![super::wal_item(RULE_A, ingress, bytes, time)],
                time,
            )
            .unwrap()
            .seq_id,
        );
    }
    assert!(wal.mark_sent(seqs[0]).unwrap());
    let original = wal.pending();
    let next = wal.next_seq_id();
    let old_file = std::fs::read(&path).unwrap();
    // Both eligible single-item frames fit separately. Their total
    // encoded size exceeds the configured short-run packing limit.
    // An invalid rewrite could otherwise poison the next startup.
    assert_eq!(wal.compact(H + 10_000).unwrap().packed_slots, 0);
    assert_eq!(std::fs::read(&path).unwrap(), old_file);
    assert_eq!(wal.pending(), original);
    assert_eq!(wal.next_seq_id(), next);
    drop(wal);
    let reopened = TrafficWal::open(path, cfg).unwrap();
    assert_eq!(reopened.pending(), original);
    assert_eq!(reopened.next_seq_id(), next);
    assert!(reopened.is_sent(seqs[0]));
    assert!(!reopened.is_sent(seqs[1]) && !reopened.is_sent(seqs[2]));
}

#[tokio::test]
async fn paired_bytes_keep_the_original_hour_and_owner_after_deferral() {
    let dir = temp_dir("billing-paired");
    let (signing, _) = panel();
    let mut harness = reopen(&dir, &signing, 8);
    install(&mut harness).await;
    let rt = &harness.runtime;
    let metrics = rt.metrics_for(Uuid::parse_str(RULE_A).unwrap());

    metrics.raw_in.add(17);
    metrics.add_forwarded(17);
    assert!(rt.flush_traffic(H + 3599, false).await.unwrap().deferred);
    assert_eq!(metrics.wire_totals(), (0, 0));
    assert_eq!(rt.wal().pending_count(), 0);

    metrics.raw_out.add(29);
    metrics.add_forwarded(29);
    metrics.wire_rx.add(4);
    let flush = rt.flush_periodic_traffic(H + 3601).await.unwrap();
    assert!(flush.report_seq_id.is_some());
    let [report]: [_; 1] = rt.wal().pending().try_into().unwrap();
    assert_eq!(report.items.len(), 2);
    for item in &report.items {
        assert_eq!(item.rule_id, RULE_A);
        assert_eq!(item.user_id, "user-1");
        assert_eq!(item.leg_role, i32::from(LegRole::Ingress));
    }
    assert_eq!(
        report
            .items
            .iter()
            .map(|i| (
                i.period_hour_unix,
                i.raw_in,
                i.raw_out,
                i.wire_rx,
                i.wire_tx
            ))
            .collect::<Vec<_>>(),
        [(H + 3599, 17, 0, 17, 17), (H + 3601, 0, 29, 33, 29)]
    );
    assert_eq!(
        rt.flush_periodic_traffic(H + 3602)
            .await
            .unwrap()
            .report_seq_id,
        None
    );
    harness.runtime.shutdown_and_flush().await.unwrap();
    drop(harness);
    let replay = TrafficWal::open(dir.join("traffic.wal"), WalConfig::default()).unwrap();
    assert_eq!(replay.pending(), vec![report]);
}

#[tokio::test]
async fn acknowledged_quota_reports_only_the_selected_rule_and_preserves_the_shared_trigger() {
    let (signing, _) = panel();
    let mut harness = reopen(&temp_dir("quota-cadence"), &signing, 16);
    let mut full = full_with_epoch(
        "epoch-1",
        1,
        vec![minimal_rule(RULE_A, 1), minimal_rule(super::RULE_B, 1)],
    );
    sign_full(&mut full, &harness.signing);
    harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    harness.link.set_connected(true, H);
    let rt = &harness.runtime;
    let a = rt.metrics_for(Uuid::parse_str(RULE_A).unwrap());
    let b = rt.metrics_for(Uuid::parse_str(super::RULE_B).unwrap());
    let ack = |seq_id, accepted_items| TrafficBatchAck {
        seq_id,
        accepted_items,
        accelerated_rule_ids: vec![RULE_A.to_owned()],
        quota_near_limit: true,
        remaining_bytes: None,
        cumulative_accounting: false,
    };
    a.raw_in.add(7);
    b.raw_in.add(9);
    assert!(rt.check_early_traffic(H).await.unwrap().deferred);
    let first = rt
        .flush_periodic_traffic(H)
        .await
        .unwrap()
        .report_seq_id
        .unwrap();
    a.raw_in.add(13);
    b.raw_in.add(19);
    assert!(!rt.on_traffic_ack(&ack(first, 1)).unwrap());
    assert!(rt.check_early_traffic(H + 1).await.unwrap().deferred);
    assert!(rt.on_traffic_ack(&ack(first, 2)).unwrap());
    assert!(!rt.on_traffic_ack(&ack(first, 2)).unwrap());
    let second = rt.check_early_traffic(H + 2).await.unwrap();
    assert!(second.sent);
    let [report]: [_; 1] = rt.wal().pending().try_into().unwrap();
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].rule_id, RULE_A);
    assert_eq!(report.items[0].raw_in, 13);
    assert_eq!(b.raw_in.load(), 19);
    // One in-flight report suppresses extra work. A complete ACK keeps
    // the early window open. Offline sampling uses the normal cadence.
    a.raw_out.add(17);
    assert!(rt.check_early_traffic(H + 3).await.unwrap().deferred);
    assert!(rt.on_traffic_ack(&ack(report.seq_id, 1)).unwrap());
    harness.link.set_connected(false, H + 3);
    assert!(rt.check_early_traffic(H + 4).await.unwrap().deferred);
    harness.link.set_connected(true, H + 5);
    let third = rt
        .check_early_traffic(H + 5)
        .await
        .unwrap()
        .report_seq_id
        .unwrap();
    assert!(rt.on_traffic_ack(&ack(third, 1)).unwrap());
    // Only the other rule has bytes. No reports, WAL or sequence churn.
    let next = rt.wal().next_seq_id();
    assert!(rt.check_early_traffic(H + 6).await.unwrap().deferred);
    assert_eq!(rt.wal().next_seq_id(), next);
    assert_eq!(rt.wal().pending_count(), 0);

    // 13 + 17 bytes already sampled count towards the shared trigger.
    // Rule B (potentially billed by max direction) still produces one delta.
    b.raw_out.add(rt.config().early_flush_bytes - 19 - 30);
    let fourth = rt.check_early_traffic(H + 7).await.unwrap();
    assert!(fourth.sent);
    let [report]: [_; 1] = rt.wal().pending().try_into().unwrap();
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].rule_id, super::RULE_B);
    assert_eq!(report.items[0].raw_in, 19);
    assert_eq!(report.items[0].raw_out, rt.config().early_flush_bytes - 49);
    assert_eq!(
        rt.flush_periodic_traffic(H + 10)
            .await
            .unwrap()
            .report_seq_id,
        None
    );
}

#[tokio::test]
async fn only_active_metered_rules_can_trigger_the_lower_payload_threshold() {
    const MIB: u64 = 1024 * 1024;
    let (signing, _) = panel();
    let mut harness = reopen(&temp_dir("quota-waterline"), &signing, 8);
    install(&mut harness).await;
    harness.link.set_connected(true, H);
    let rt = &harness.runtime;
    let metrics = rt.metrics_for(Uuid::parse_str(RULE_A).unwrap());
    metrics.raw_in.add(32 * MIB);
    assert!(rt.check_early_traffic(H).await.unwrap().deferred);
    let first = rt
        .flush_periodic_traffic(H)
        .await
        .unwrap()
        .report_seq_id
        .unwrap();
    assert!(
        rt.on_traffic_ack(&TrafficBatchAck {
            seq_id: first,
            accepted_items: 1,
            accelerated_rule_ids: vec![RULE_A.to_owned()],
            quota_near_limit: false,
            remaining_bytes: None,
            cumulative_accounting: false,
        })
        .unwrap()
    );
    metrics.raw_in.add(31 * MIB);
    metrics.wire_rx.add(2 * MIB);
    assert!(rt.check_early_traffic(H + 1).await.unwrap().deferred);
    metrics.raw_out.add(MIB);
    let second = rt
        .check_early_traffic(H + 2)
        .await
        .unwrap()
        .report_seq_id
        .unwrap();
    let [report]: [_; 1] = rt.wal().pending().try_into().unwrap();
    assert_eq!(report.items[0].raw_in, 31 * MIB);
    assert_eq!(report.items[0].raw_out, MIB);
    assert_eq!(report.items[0].wire_rx, 2 * MIB);
    // An ACK without eligible rules restores the normal schedule.
    assert!(
        rt.on_traffic_ack(&TrafficBatchAck {
            seq_id: second,
            accepted_items: 1,
            ..Default::default()
        })
        .unwrap()
    );
    metrics.raw_in.add(32 * MIB);
    assert!(rt.check_early_traffic(H + 3).await.unwrap().deferred);
    assert!(rt.flush_periodic_traffic(H + 10).await.unwrap().sent);
}

#[tokio::test]
async fn reaudit_failed_drains_in_one_second_preserve_max_inout_charges() {
    let (signing, _) = panel();
    let mut harness = reopen(&temp_dir("reaudit-same-second"), &signing, 2);
    install(&mut harness).await;
    let rt = &harness.runtime;
    let metrics = rt.metrics_for(Uuid::parse_str(RULE_A).unwrap());
    for i in 0..2 {
        metrics.diag_bytes.add(1);
        rt.flush_periodic_traffic(H + i).await.unwrap();
    }
    metrics.raw_in.add(100);
    assert!(rt.flush_periodic_traffic(H + 2).await.is_err());
    metrics.raw_out.add(100);
    assert!(rt.flush_traffic(H + 2, true).await.is_err());
    for report in rt.wal().pending() {
        assert!(
            rt.on_traffic_ack(&TrafficBatchAck {
                seq_id: report.seq_id,
                accepted_items: 1,
                ..Default::default()
            })
            .unwrap()
        );
    }
    rt.flush_periodic_traffic(H + 3).await.unwrap();
    let reports = rt.wal().pending();
    assert_eq!(reports.len(), 2, "retries need distinct WAL sequences");
    for (report, expected) in reports.iter().zip([(100, 0), (0, 100)]) {
        let [item] = report.items.as_slice() else {
            panic!("one independent sample per batch")
        };
        assert_eq!(item.period_hour_unix, H + 2);
        assert_eq!((item.raw_in, item.raw_out), expected);
    }
    assert!(reports[0].seq_id < reports[1].seq_id);
    assert!(
        rt.flush_periodic_traffic(H + 4)
            .await
            .unwrap()
            .report_seq_id
            .is_none()
    );
}
