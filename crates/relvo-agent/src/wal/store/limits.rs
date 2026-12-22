//! Partition before the first handoff. A sequence that may already have
//! a panel receipt must never be renumbered or have its contents changed.
use std::collections::{HashMap, HashSet};

use relvo_proto::v1::{TrafficBatchReport, TrafficDeltaItem};
use relvo_proto::{MAX_CONTROL_FRAME_BYTES, MAX_TRAFFIC_ITEMS, Message};

use super::{FRAME_OVERHEAD, KIND_BATCH, StoredBatch, TrafficWal, WalError, encode_frame};

// ControlEnvelope with a UUID msg_id, int64 timestamp, payload tag and length.
// Leave room for maximum-width varints and the outer message framing.
const ENVELOPE_OVERHEAD: usize = 128;

pub(super) fn validate_samples(
    items: &[TrafficDeltaItem],
    reported_at: i64,
) -> Result<(), &'static str> {
    if items.is_empty() {
        return Err("empty traffic batch");
    }
    if reported_at <= 0 || items.iter().any(|item| item.period_hour_unix <= 0) {
        return Err("traffic batch and sample times must be positive");
    }
    Ok(())
}

fn key(item: &TrafficDeltaItem) -> (&str, i32, i64) {
    (
        &item.rule_id,
        item.leg_role,
        item.period_hour_unix.div_euclid(3600),
    )
}

pub(super) fn fits_wire(report: &TrafficBatchReport) -> bool {
    report.items.len() <= MAX_TRAFFIC_ITEMS
        && report.encoded_len() <= MAX_CONTROL_FRAME_BYTES - ENVELOPE_OVERHEAD
}

/// Only pack a short run eagerly when every hourly key is distinct,
/// or a current cumulative receiver confirms support for multiple samples.
/// The page still preserves every observation and its receipt boundary.
#[derive(Default)]
struct Boundaries<'a> {
    seen: HashSet<(&'a str, i32, i64)>,
    direction: HashMap<(&'a str, i32, i64), std::cmp::Ordering>,
}
impl<'a> Boundaries<'a> {
    fn accepts(&mut self, item: &'a TrafficDeltaItem, cumulative: bool) -> bool {
        let hour = key(item);
        if !cumulative {
            return self.seen.insert(hour);
        }
        if !self.seen.insert((hour.0, hour.1, item.period_hour_unix)) {
            return false;
        }
        if item.wire_rx == item.wire_tx {
            return true;
        }
        let dir = item.wire_rx.cmp(&item.wire_tx);
        *self.direction.entry(hour).or_insert(dir) == dir
    }
}
pub(super) fn small_run_fits<'a>(
    sources: impl Iterator<Item = &'a TrafficBatchReport>,
    cumulative: bool,
    frame_limit: usize,
) -> bool {
    let mut seen = Boundaries::default();
    let mut items = 0;
    let mut bytes = FRAME_OVERHEAD;
    for report in sources {
        items += report.items.len();
        bytes = bytes.saturating_add(report.encoded_len());
        if items > MAX_TRAFFIC_ITEMS
            || bytes > frame_limit
            || !report
                .items
                .iter()
                .all(|item| seen.accepts(item, cumulative))
        {
            return false;
        }
    }
    true
}

impl TrafficWal {
    pub(super) fn fits(&self, report: &TrafficBatchReport) -> bool {
        fits_wire(report)
            && report.encoded_len().saturating_add(FRAME_OVERHEAD) <= self.config.max_frame_len
    }

    /// Sync a prefix of whole reports together. When space is tight even
    /// one slot must allow progress. Return (first sequence, durable items)
    /// so only the suffix is recredited. Errors leave every item uncommitted.
    pub(crate) fn append_drains(
        &self,
        node_id: &str,
        items: &[TrafficDeltaItem],
        cuts: &[usize],
        now: i64,
    ) -> Result<(u64, usize), WalError> {
        validate_samples(items, now).map_err(WalError::InvalidSample)?;
        let mut inner = super::lock(&self.inner)?;
        let first = inner.next_seq_id;
        let slots = self
            .config
            .max_pending_batches
            .saturating_sub(inner.batches.len());
        if slots == 0 {
            return Err(WalError::Full("too many pending batches"));
        }
        let mut reports = self.partition(node_id, items, cuts, now, first, slots)?;
        let mut frames = Vec::new();
        let mut count = 0;
        let mut next = first;
        for report in &reports {
            let frame = encode_frame(KIND_BATCH, &report.encode_to_vec());
            let size = inner
                .file_bytes
                .saturating_add(frames.len() as u64)
                .saturating_add(frame.len() as u64);
            if size > self.config.max_file_bytes {
                break;
            }
            frames.extend(frame);
            next = report.seq_id + 1;
            count += report.items.len();
        }
        if count == 0 {
            return Err(WalError::Full("wal file size limit reached"));
        }
        self.append_frame(&mut inner, &frames)?;
        inner.next_seq_id = next;
        reports.retain(|report| report.seq_id < next);
        for report in reports {
            inner.batches.insert(
                report.seq_id,
                StoredBatch {
                    entry: super::Entry::Single(report),
                    sent: false,
                },
            );
        }
        Ok((first, count))
    }

    fn partition(
        &self,
        node: &str,
        items: &[TrafficDeltaItem],
        cuts: &[usize],
        at: i64,
        mut next: u64,
        slots: usize,
    ) -> Result<Vec<TrafficBatchReport>, WalError> {
        let mut reports = Vec::new();
        let mut tail = items;
        while !tail.is_empty() && reports.len() < slots {
            // Bytes from the same sampler drain share one per-hour sum.
            // Retained drains still have independent rounding windows.
            // Only offline compaction may later combine eligible reports.
            let mut origins = HashMap::new();
            let mut seen = Boundaries::default();
            let offset = items.len() - tail.len();
            let mut n = 0;
            for item in tail.iter().take(MAX_TRAFFIC_ITEMS) {
                let drain = cuts.partition_point(|&cut| cut <= offset + n);
                if *origins.entry(key(item)).or_insert(drain) != drain {
                    break;
                }
                if !seen.accepts(item, true) {
                    break;
                }
                n += 1;
            }
            let mut report = TrafficBatchReport {
                node_id: node.to_owned(),
                seq_id: next,
                reported_at_unix: at,
                items: tail[..n].to_vec(),
            };
            while !self.fits(&report) {
                if report.items.len() == 1 {
                    return Err(WalError::Full("single item exceeds traffic frame limit"));
                }
                report.items.truncate(report.items.len() / 2);
            }
            next = next
                .checked_add(1)
                .ok_or(WalError::Full("seq_id space exhausted"))?;
            tail = &tail[report.items.len()..];
            reports.push(report);
        }
        Ok(reports)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::WalConfig;
    use crate::wal::format::{KIND_SENT, encode_u64_frame};
    use std::path::PathBuf;

    fn path() -> PathBuf {
        std::env::temp_dir().join(format!("traffic-limits-{}.wal", uuid::Uuid::new_v4()))
    }

    fn items(n: usize, at: i64) -> Vec<TrafficDeltaItem> {
        (0..n)
            .map(|i| TrafficDeltaItem {
                rule_id: i.to_string(),
                period_hour_unix: at,
                raw_in: 1,
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn precise_seconds_share_a_drain_but_retries_keep_their_own_rounding_window() {
        let path = path();
        let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
        let mut drains = crate::telemetry::sampler::Drains {
            items: (3601..=3612).flat_map(|t| items(1, t)).collect(),
            cuts: vec![2, 5],
        };
        drains.discard_prefix(2);
        assert_eq!(drains.cuts, [3]);
        wal.append_drains("node", &drains.items, &drains.cuts, 3613)
            .unwrap();
        drop(wal);
        let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
        let stored = wal.pending();
        assert_eq!(
            stored.iter().map(|r| r.items.len()).collect::<Vec<_>>(),
            [3, 7]
        );
        assert_eq!(
            stored.into_iter().flat_map(|r| r.items).collect::<Vec<_>>(),
            drains.items
        );
        drop(wal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn same_hour_max_and_fractional_charges_keep_their_original_boundaries() {
        for bytes in [100, 3] {
            let path = path();
            let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
            for (at, incoming, outgoing) in [(3601, bytes, 0), (3602, 0, bytes)] {
                wal.append_batch(
                    "node",
                    vec![TrafficDeltaItem {
                        rule_id: "rule".into(),
                        raw_in: incoming,
                        raw_out: outgoing,
                        wire_rx: incoming,
                        wire_tx: outgoing,
                        period_hour_unix: at,
                        ..Default::default()
                    }],
                    at,
                )
                .unwrap();
            }
            let original = wal.pending();
            assert_eq!(wal.compact(7200).unwrap().packed_slots, 0);
            drop(wal);
            let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
            assert_eq!(wal.pending(), original);
            assert_eq!(wal.pending_ids(8).unwrap(), [1, 2]);
            drop(wal);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn cumulative_reports_keep_exact_seconds_and_preserve_nic_max() {
        for flip in [false, true] {
            let path = path();
            let cfg = WalConfig::default();
            let wal = TrafficWal::open(&path, cfg).unwrap();
            let request = wal.append_batch("node", items(1, 3500), 3500).unwrap();
            wal.mark_sent(request.seq_id).unwrap();
            assert!(
                wal.ack_current(&relvo_proto::v1::TrafficBatchAck {
                    seq_id: request.seq_id,
                    accepted_items: 1,
                    cumulative_accounting: true,
                    ..Default::default()
                })
                .unwrap()
            );
            for at in [3599, 3600, 3601] {
                let reversed = flip && at == 3601;
                let mut rows = items(1, at);
                rows[0].wire_rx = if reversed { 2 } else { 1 };
                rows[0].wire_tx = if reversed { 1 } else { 2 };
                wal.append_batch("node", rows, at).unwrap();
            }
            assert_eq!(
                wal.compact(6000).unwrap().packed_slots,
                if flip { 0 } else { 2 }
            );
            drop(wal);
            let reopened = TrafficWal::open(&path, cfg).unwrap();
            let observed = reopened
                .pending()
                .into_iter()
                .flat_map(|r| r.items)
                .map(|s| s.period_hour_unix)
                .collect::<Vec<_>>();
            assert_eq!(observed, [3599, 3600, 3601]);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn fresh_reports_obey_item_and_control_frame_limits() {
        let path = path();
        let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
        assert_eq!(
            wal.append_drains("node", &items(4096, 1), &[], 1).unwrap(),
            (1, 4096)
        );
        assert!(wal.append_batch("node", items(4097, 1), 1).is_err());
        assert_eq!(
            wal.append_drains("node", &items(4097, 1), &[], 1).unwrap(),
            (2, 4097)
        );
        let mut large = items(2, 1);
        for i in &mut large {
            i.user_id = "x".repeat(MAX_CONTROL_FRAME_BYTES / 2);
        }
        assert_eq!(wal.append_drains("node", &large, &[], 1).unwrap(), (4, 2));
        drop(wal);
        let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
        let reports = wal.pending();
        assert!(reports.iter().all(fits_wire));
        assert_eq!(
            reports.iter().map(|r| r.items.len()).collect::<Vec<_>>(),
            [4096, 4096, 1, 1, 1]
        );
        drop(wal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn five_thousand_items_across_hours_stay_deliverable() {
        let path = path();
        let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
        for hour in 1..=5 {
            wal.append_batch("node", items(1000, hour * 3600), hour * 3600)
                .unwrap();
        }
        let original = wal.pending();
        assert_eq!(wal.compact(6 * 3600).unwrap().packed_slots, 0);
        assert_eq!(wal.pending(), original);
        drop(wal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unusable_complete_batches_refuse_replay_without_rewriting_the_file() {
        for items in [items(MAX_TRAFFIC_ITEMS + 1, 3601), items(1, 0), Vec::new()] {
            for sent in [false, true] {
                let path = path();
                let report = TrafficBatchReport {
                    node_id: "node".into(),
                    seq_id: 1,
                    items: items.clone(),
                    reported_at_unix: 3601,
                };
                let mut bytes = encode_frame(KIND_BATCH, &report.encode_to_vec());
                if sent {
                    bytes.extend(encode_u64_frame(KIND_SENT, 1));
                }
                bytes.extend([0, 0]); // An incomplete tail must not obscure the invalid batch.
                std::fs::write(&path, &bytes).unwrap();
                assert!(matches!(
                    TrafficWal::open(&path, WalConfig::default()),
                    Err(WalError::Corrupt { .. })
                ));
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    #[test]
    fn invalid_sample_times_do_not_consume_a_sequence_or_write_a_prefix() {
        let path = path();
        let wal = TrafficWal::open(&path, WalConfig::default()).unwrap();
        assert!(matches!(
            wal.append_batch("node", items(1, 0), 3601),
            Err(WalError::InvalidSample(_))
        ));
        let mut samples = items(MAX_TRAFFIC_ITEMS + 1, 3601);
        samples.last_mut().unwrap().period_hour_unix = -1;
        assert!(matches!(
            wal.append_drains("node", &samples, &[], 3601),
            Err(WalError::InvalidSample(_))
        ));
        assert_eq!(wal.pending_count(), 0);
        assert_eq!(wal.next_seq_id(), 1);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        drop(wal);
        std::fs::remove_file(path).unwrap();
    }
}
