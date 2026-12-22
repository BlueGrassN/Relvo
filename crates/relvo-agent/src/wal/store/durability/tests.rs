#![cfg(test)]
use super::*;
use crate::wal::{WalConfig, store::lock};
use relvo_proto::v1::{TrafficBatchAck, TrafficDeltaItem};
use std::fs;

fn location() -> PathBuf {
    std::env::temp_dir().join(format!("wal-durable-{}", uuid::Uuid::new_v4()))
}

fn append(wal: &TrafficWal) -> Result<u64, WalError> {
    wal.append_batch(
        "node",
        vec![TrafficDeltaItem {
            rule_id: "route".into(),
            period_hour_unix: 10,
            raw_in: 100,
            ..Default::default()
        }],
        10,
    )
    .map(|r| r.seq_id)
}

#[test]
#[cfg(unix)]
fn directory_sync_failure_after_replace_blocks_handoff_until_repaired() {
    let root = location();
    let parent = root.join("active");
    let displaced = root.join("displaced");
    let path = parent.join("journal");
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(append(&wal).unwrap(), 1);
    let original = wal.prepare_handoff(1).unwrap();
    assert!(original.is_some());
    let next_path = parent.join("next");
    let bytes = fs::copy(&path, &next_path).unwrap();
    let next = OpenOptions::new().append(true).open(&next_path).unwrap();
    next.sync_all().unwrap();
    fs::rename(&next_path, &path).unwrap();
    // Hide the directory in the interval after rename but before fsync.
    fs::rename(&parent, &displaced).unwrap();
    {
        let mut inner = lock(&wal.inner).unwrap();
        wal.install(&mut inner, next, bytes);
        assert_eq!(inner.repair, Repair::Directory);
    }
    let ack = TrafficBatchAck {
        seq_id: 1,
        accepted_items: 1,
        ..Default::default()
    };
    assert!(wal.prepare_handoff(1).is_err());
    assert!(append(&wal).is_err());
    assert!(wal.ack_current(&ack).is_err());
    assert_eq!(wal.pending_count(), 1);
    assert_eq!(wal.next_seq_id(), 2);
    fs::rename(&displaced, &parent).unwrap();
    assert_eq!(wal.prepare_handoff(1).unwrap(), original);
    assert!(wal.ack_current(&ack).unwrap());
    assert!(!wal.ack_current(&ack).unwrap());
    assert_eq!(append(&wal).unwrap(), 2);
    drop(wal);
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(wal.pending_count(), 1);
    assert_eq!(wal.min_retained_seq_id(), 2);
    assert_eq!(wal.next_seq_id(), 3);
    drop(wal);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_truncate_cannot_become_an_interior_frame_on_retry() {
    let root = location();
    let path = root.join("journal");
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(append(&wal).unwrap(), 1);
    let before = fs::read(&path).unwrap();
    // A partial write remains on disk. A read-only descriptor then makes
    // both write and rollback fail on the actual file, not just the writer.
    {
        let mut inner = lock(&wal.inner).unwrap();
        inner.file.write_all(&[0, 0, 1]).unwrap();
        inner.file = File::open(&path).unwrap();
    }
    assert!(append(&wal).is_err());
    assert_eq!(lock(&wal.inner).unwrap().repair, Repair::Tail);
    assert!(append(&wal).is_err());
    assert!(wal.prepare_handoff(1).is_err());
    assert_eq!(wal.next_seq_id(), 2);
    assert_eq!(fs::read(&path).unwrap().len(), before.len() + 3);
    lock(&wal.inner).unwrap().file = OpenOptions::new().append(true).open(&path).unwrap();
    assert_eq!(append(&wal).unwrap(), 2);
    assert!(fs::read(&path).unwrap().starts_with(&before));
    drop(wal);
    let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(wal.pending_count(), 2);
    assert_eq!(wal.next_seq_id(), 3);
    drop(wal);
    fs::remove_dir_all(root).unwrap();
}
