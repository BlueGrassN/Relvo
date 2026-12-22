#![cfg(test)]
//! Fault and accounting-boundary regression tests for offline pages.
use super::super::{KIND_ACK, KIND_SENT, TrafficWal, WalConfig, encode_u64_frame};
use super::*;
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use relvo_proto::v1::{TrafficBatchAck, TrafficDeltaItem, TrafficPageColumns};
use relvo_proto::{MAX_TRAFFIC_ITEMS, traffic_page::BLOCK_BYTES};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

fn seed(wal: &TrafficWal) -> Vec<TrafficBatchReport> {
    (0_u64..22)
        .map(|n| {
            let instant = 86_399 + i64::try_from(n / 4).unwrap();
            let item = TrafficDeltaItem {
                rule_id: "same-rule".to_owned(),
                leg_role: 1,
                user_id: format!("user-{}", n % 2),
                raw_in: n,
                raw_out: 100 - n,
                wire_rx: 100 - n,
                wire_tx: n,
                diag_bytes: 77,
                period_hour_unix: instant,
            };
            let reverse = TrafficDeltaItem {
                leg_role: 2,
                wire_rx: n,
                wire_tx: 100 - n,
                ..item.clone()
            };
            let node = if n < 18 { "node-a" } else { "node-b" };
            wal.append_batch(node, vec![item, reverse], instant + 30)
                .unwrap()
        })
        .collect()
}

fn folder() -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("wal-page-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    root
}
fn wal(path: &Path) -> TrafficWal {
    TrafficWal::open(path, WalConfig::default()).unwrap()
}

#[test]
fn sent_report_fences_pages_across_days_users_legs_and_equal_seconds() {
    let root = folder();
    let path = root.join("journal");
    let original = {
        let journal = wal(&path);
        let original = seed(&journal);
        assert!(journal.mark_sent(9).unwrap());
        assert_eq!(journal.compact(86_440).unwrap().packed_slots, 0);
        assert_eq!(journal.compact(87_500).unwrap().packed_slots, 18);
        assert_eq!(journal.pending_count(), 4);
        assert_eq!(journal.try_pending().unwrap(), original);
        original
    };
    let journal = wal(&path);
    assert_eq!(journal.try_pending().unwrap(), original);
    assert!(journal.is_sent(9));
    assert!(!journal.is_sent(10));
    assert_eq!(journal.pending_ids(8).unwrap(), [1]);
    assert!(
        !journal
            .ack(&TrafficBatchAck {
                seq_id: 1,
                accepted_items: 16,
                ..Default::default()
            })
            .unwrap()
    );
    let Some(Payload::TrafficBatchReport(sent)) = journal.prepare_handoff(9).unwrap() else {
        panic!()
    };
    assert_eq!(sent, original[8]);
    drop(journal);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn page_rewrite_failure_keeps_originals_and_torn_ack_reopens_whole_sent_page() {
    let root = folder();
    let path = root.join("journal");
    let tmp = root.join("journal.tmp");
    let journal = wal(&path);
    let original = seed(&journal);
    let initial = fs::read(&path).unwrap();
    fs::create_dir(&tmp).unwrap();
    assert!(journal.compact(87_500).is_err());
    assert_eq!(journal.try_pending().unwrap(), original);
    assert_eq!(fs::read(&path).unwrap(), initial);
    fs::remove_dir(tmp).unwrap();
    journal.compact(87_500).unwrap();
    journal.mark_sent(1).unwrap();
    drop(journal);
    let intact = fs::read(&path).unwrap();
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    let ack = encode_u64_frame(KIND_ACK, 1);
    file.write_all(&ack[..ack.len() - 1]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let journal = wal(&path);
    assert!(journal.is_sent(1));
    assert_eq!(journal.try_pending().unwrap(), original);
    assert_eq!(fs::read(&path).unwrap(), intact);
    drop(journal);
    fs::remove_dir_all(root).unwrap();
}

fn reject(path: &Path, body: &[u8]) {
    let mut bytes = encode_frame(KIND_PAGE, body);
    bytes.extend_from_slice(&encode_u64_frame(KIND_SENT, 1)[..4]);
    fs::write(path, &bytes).unwrap();
    assert!(matches!(
        TrafficWal::open(path, WalConfig::default()),
        Err(WalError::Corrupt { .. })
    ));
    assert_eq!(fs::read(path).unwrap(), bytes);
}
fn zip(raw: &[u8]) -> Vec<u8> {
    let mut writer = ZlibEncoder::new(Vec::new(), Compression::fast());
    writer.write_all(raw).unwrap();
    writer.finish().unwrap()
}

#[test]
fn valid_outer_frame_cannot_hide_bad_counters_order_or_oversized_decompression() {
    let root = folder();
    let path = root.join("bad-page");
    let reports = seed(&wal(&root.join("real")));
    let wire = TrafficPageFrame::pack(&reports[..18]).unwrap();
    let mut raw = Vec::new();
    ZlibDecoder::new(wire.zlib_columns.as_slice())
        .read_to_end(&mut raw)
        .unwrap();
    let columns = TrafficPageColumns::decode(raw.as_slice()).unwrap();
    let mut altered = columns.clone();
    altered.streams[0].wire_rx += 1;
    reject(&path, &zip(&altered.encode_to_vec()));
    let mut duplicate = columns.clone();
    duplicate.boundaries[2] = 0;
    reject(&path, &zip(&duplicate.encode_to_vec()));
    let mut off_hour = columns.clone();
    off_hour.observations[1] = 3600;
    reject(&path, &zip(&off_hour.encode_to_vec()));
    let raw = columns.encode_to_vec();
    let mut frame = zip(&raw);
    frame.push(0);
    reject(&path, &frame);
    frame.truncate(frame.len() - 2);
    reject(&path, &frame);
    reject(&path, &zip(&vec![0; BLOCK_BYTES + 1]));
    reject(&path, &zip(&[18_u8, 0].repeat(MAX_TRAFFIC_ITEMS + 1)));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn no_projection_can_wrap_an_hourly_counter_or_hide_a_reused_sequence() {
    let root = folder();
    let path = root.join("journal");
    let mut reports = seed(&wal(&path));
    reports[0].items[0].raw_in = u64::MAX;
    assert!(matches!(Page::pack(&reports[..18]), Err(WalError::Full(_))));
    let page = Page::pack(&reports[1..18]).unwrap();
    let mut file = File::create(&path).unwrap();
    file.write_all(&page.frame).unwrap();
    file.write_all(&encode_frame(KIND_BATCH, &reports[5].encode_to_vec()))
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        TrafficWal::open(&path, WalConfig::default()),
        Err(WalError::Corrupt { .. })
    ));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn clock_adjustment_and_sequence_gaps_roundtrip_with_a_failed_post_ack_checkpoint() {
    let root = folder();
    let path = root.join("journal");
    let mut reports = seed(&wal(&path));
    reports.truncate(18);
    reports[3].reported_at_unix = 1;
    reports[8].reported_at_unix = i64::MAX;
    reports[17].seq_id = 50;
    let page = Page::pack(&reports).unwrap();
    fs::write(&path, &page.frame).unwrap();
    let journal = wal(&path);
    assert_eq!(journal.try_pending().unwrap(), reports);
    journal.mark_sent(1).unwrap();
    fs::create_dir(root.join("journal.tmp")).unwrap();
    assert!(
        journal
            .ack(&TrafficBatchAck {
                seq_id: 1,
                accepted_items: 36,
                ..Default::default()
            })
            .unwrap()
    );
    drop(journal);
    let reopened = wal(&path);
    assert_eq!(reopened.pending_count(), 0);
    assert_eq!(reopened.next_seq_id(), 51);
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn full_page_survives_partial_ack_and_restart_without_absorbing_the_tail() {
    let root = folder();
    let path = root.join("journal");
    let item = |n: u64| TrafficDeltaItem {
        rule_id: "same-rule".into(),
        leg_role: 1,
        raw_in: n,
        raw_out: 9999 - n,
        wire_rx: n,
        wire_tx: 9999 - n,
        period_hour_unix: 3601,
        ..Default::default()
    };
    let journal = wal(&path);
    let mut expected = Vec::new();
    for n in 0..8 {
        let rows = (0..MAX_TRAFFIC_ITEMS / 8)
            .map(|i| item(u64::try_from(i).unwrap() + n))
            .collect();
        expected.push(
            journal
                .append_batch("node", rows, 3700 + i64::try_from(n).unwrap())
                .unwrap(),
        );
    }
    assert_eq!(journal.compact(4500).unwrap().packed_slots, 7);
    let tail = journal.append_batch("node", vec![item(11)], 3710).unwrap();
    assert_eq!(journal.compact(5000).unwrap().packed_slots, 0);
    let handoff = |log: &TrafficWal| match log.prepare_handoff(1).unwrap().unwrap() {
        Payload::TrafficPageFrame(wire) => wire,
        _ => panic!("expected a traffic page"),
    };
    let first = handoff(&journal);
    assert_eq!(first.item_count as usize, MAX_TRAFFIC_ITEMS);
    assert_eq!(first.report_count, 8);
    assert_eq!(first.unpack().unwrap().reports, expected);
    let mut receipt = TrafficBatchAck {
        seq_id: 1,
        accepted_items: first.item_count - 1,
        ..Default::default()
    };
    assert!(!journal.ack(&receipt).unwrap());
    drop(journal);
    let reopened = wal(&path);
    assert_eq!(handoff(&reopened), first);
    receipt.accepted_items = first.item_count;
    assert!(reopened.ack(&receipt).unwrap());
    assert!(!reopened.ack(&receipt).unwrap());
    drop(reopened);
    let final_log = wal(&path);
    assert_eq!(final_log.try_pending().unwrap(), [tail]);
    assert_eq!(final_log.next_seq_id(), 10);
    drop(final_log);
    fs::remove_dir_all(root).unwrap();
}
