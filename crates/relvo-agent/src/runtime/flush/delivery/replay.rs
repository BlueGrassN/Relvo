#![cfg(test)]
//! Exercise the actual authenticated-window ACK policy with real WAL frames.
use super::*;
use crate::wal::WalConfig;
use relvo_proto::Message;
use relvo_proto::v1::TrafficDeltaItem;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

fn queue(w: &mut Window, wal: &TrafficWal, when: Instant) -> Vec<ControlEnvelope> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(WINDOW);
    let keys = w.pump(wal, when, |env| tx.try_send(env).is_ok()).unwrap();
    let mut sent = Vec::new();
    while let Ok(env) = rx.try_recv() {
        sent.push(env);
    }
    assert_eq!(sent.len(), keys.len());
    sent
}

fn packet(env: &ControlEnvelope) -> relvo_proto::v1::TrafficBatchPage {
    let Some(Payload::TrafficPageFrame(page)) = &env.payload else {
        panic!("expected replay page")
    };
    page.unpack().expect("validated page")
}

fn populate(wal: &TrafficWal, first: u64) {
    for seq in first..first + 16 {
        let r = wal
            .append_batch(
                "node",
                vec![TrafficDeltaItem {
                    rule_id: "route".to_owned(),
                    user_id: "user".to_owned(),
                    raw_in: seq,
                    raw_out: 100 - seq,
                    wire_rx: if seq % 2 == 0 { 1 } else { 2 },
                    wire_tx: if seq % 2 == 0 { 2 } else { 1 },
                    diag_bytes: 1,
                    period_hour_unix: 3599 + i64::try_from(seq / 6).unwrap(),
                    ..Default::default()
                }],
                100,
            )
            .unwrap();
        assert_eq!(r.seq_id, seq);
    }
    assert_eq!(wal.compact(1300).unwrap().packed_slots, 15);
}

#[test]
fn stale_partial_and_out_of_order_receipts_never_erase_pending_pages() {
    let path = std::env::temp_dir().join(format!("wal-retry-{}", uuid::Uuid::new_v4()));
    let cfg = WalConfig::default();
    let wal = TrafficWal::open(&path, cfg).unwrap();
    populate(&wal, 1);
    let now = Instant::now();
    let mut w = Window::default();
    let first = queue(&mut w, &wal, now).pop().unwrap();
    let pages = packet(&first);
    assert_eq!(wal.try_pending().unwrap(), pages.reports);
    assert_eq!(
        queue(&mut w, &wal, now + Duration::from_secs(1)),
        Vec::<ControlEnvelope>::new()
    );
    let retry = queue(&mut w, &wal, now + ACK_TIMEOUT).pop().unwrap();
    assert_eq!(packet(&retry), pages);
    assert_eq!(retry.payload, first.payload);
    assert_ne!(first.msg_id, retry.msg_id);
    drop(wal);
    let wal = TrafficWal::open(&path, cfg).unwrap();
    assert!(wal.is_sent(1));
    populate(&wal, 17);
    let mut w = Window::default();
    let mut sent = queue(&mut w, &wal, now);
    assert_eq!(sent.len(), 1);
    let current = sent.pop().unwrap();
    assert_eq!(packet(&current), pages);
    assert_eq!(current.payload, first.payload);
    let mut ack = TrafficBatchAck {
        seq_id: 1,
        accepted_items: 16,
        ..Default::default()
    };
    for stale in [&first.msg_id, &retry.msg_id] {
        assert!(!w.acknowledge(&wal, &ack, stale).unwrap());
    }
    for n in [1, 15, 17] {
        ack.accepted_items = n;
        assert!(!w.acknowledge(&wal, &ack, &current.msg_id).unwrap());
    }
    ack.accepted_items = 16;
    ack.seq_id = 17;
    assert!(!w.acknowledge(&wal, &ack, &current.msg_id).unwrap());
    assert!(!wal.is_sent(17));
    assert_eq!(wal.min_retained_seq_id(), 1);
    assert_eq!(wal.try_pending().unwrap()[..16], pages.reports);
    ack.seq_id = 1;
    assert!(w.acknowledge(&wal, &ack, &current.msg_id).unwrap());
    assert!(!w.acknowledge(&wal, &ack, &current.msg_id).unwrap());
    let later = queue(&mut w, &wal, now).pop().unwrap();
    assert_eq!(wal.min_retained_seq_id(), 17);
    assert!(wal.is_sent(17));
    ack.seq_id = 17;
    assert!(w.acknowledge(&wal, &ack, &later.msg_id).unwrap());
    drop(wal);
    let wal = TrafficWal::open(&path, cfg).unwrap();
    assert_eq!(wal.min_retained_seq_id(), 33);
    assert_eq!(wal.pending_count(), 0);
    drop(wal);
    std::fs::remove_file(path).unwrap();
}

fn record(input: &mut impl Read) -> Vec<u8> {
    let mut n = [0; 4];
    input.read_exact(&mut n).unwrap();
    let len = u32::from_le_bytes(n);
    assert!(len <= 1024 * 1024);
    let mut packet = vec![0; usize::try_from(len).unwrap()];
    input.read_exact(&mut packet).unwrap();
    packet
}

fn file(path: &Path, name: &str) -> BufReader<File> {
    BufReader::new(File::open(path.join(name)).unwrap())
}

// When available, compare the exact exported offline frame sequence against
// receipts collected after the other endpoint's durable transactions.
#[test]
fn replay_rejects_a_short_item_count_before_accepting_exact_receipts() {
    let root = std::env::var_os("RELVO_WAL_RECEIPTS_DIR").map(PathBuf::from);
    let path = std::env::temp_dir().join(format!("wal-input-{}", uuid::Uuid::new_v4()));
    let mut receipts = root.as_ref().map(|d| {
        std::fs::copy(d.join("traffic.wal"), &path).unwrap();
        (file(d, "pages"), file(d, "acks"))
    });
    let config = WalConfig::default();
    let wal = TrafficWal::open(&path, config).unwrap();
    if receipts.is_none() {
        populate(&wal, 1);
    }
    wal.seal_replay_tail().unwrap();
    let mut w = Window::default();
    let mut count = 0;
    let mut rounds = 0;
    while wal.pending_count() > 0 {
        let sent = queue(&mut w, &wal, Instant::now());
        assert_eq!(sent.len(), 1);
        for env in sent {
            let page = packet(&env);
            let ack = if let Some((input, acks)) = &mut receipts {
                assert_eq!(page.encode_to_vec(), record(input));
                TrafficBatchAck::decode(record(acks).as_slice()).unwrap()
            } else {
                TrafficBatchAck {
                    seq_id: 1,
                    accepted_items: 16,
                    ..Default::default()
                }
            };
            let mut partial = ack.clone();
            partial.accepted_items -= 1;
            assert!(!w.acknowledge(&wal, &partial, &env.msg_id).unwrap());
            assert!(w.acknowledge(&wal, &ack, &env.msg_id).unwrap());
            count += page.reports.len();
            rounds += 1;
        }
    }
    if let Some((mut pages, mut acks)) = receipts {
        assert_eq!(pages.read(&mut [0]).unwrap(), 0);
        assert_eq!(acks.read(&mut [0]).unwrap(), 0);
        assert_eq!((count, rounds), (259_200, 64));
    } else {
        assert_eq!((count, rounds), (16, 1));
    }
    drop(wal);
    let reopened = TrafficWal::open(&path, config).unwrap();
    assert_eq!(reopened.pending_count(), 0);
    assert_eq!(reopened.next_seq_id(), u64::try_from(count).unwrap() + 1);
    eprintln!("accepted pages={rounds} original_reports={count} pending_after_restart=0");
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}
