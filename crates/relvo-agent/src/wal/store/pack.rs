//! Archive batches in whole-report pages. Never join across
//! a sent record, an immature record, an identity change or a page limit.
//! Only the last partial page of a run may be reopened. Unchanged pages
//! share their compressed bytes with the pre-commit WAL state.
use std::collections::BTreeMap;

use super::page::{Entry, PAGE_BYTES, Page, report_size};
use super::{CompactionOutcome, StoredBatch, TrafficWal, WalError, WalInner};
use relvo_proto::{MAX_TRAFFIC_ITEMS, v1::TrafficBatchReport};

type Queue = BTreeMap<u64, StoredBatch>;

struct Run {
    items: usize,
    bytes: usize,
    reports: Vec<TrafficBatchReport>,
}
impl Run {
    fn new() -> Self {
        Self {
            items: 0,
            bytes: 0,
            reports: Vec::new(),
        }
    }
    fn fits(&self, report: &TrafficBatchReport) -> bool {
        self.items + report.items.len() <= MAX_TRAFFIC_ITEMS
            && self.bytes + report_size(report) <= PAGE_BYTES
            && self
                .reports
                .first()
                .is_none_or(|first| first.node_id == report.node_id)
    }
    fn add(&mut self, report: &TrafficBatchReport) {
        self.items += report.items.len();
        self.bytes += report_size(report);
        self.reports.push(report.clone());
    }
    fn finish(&mut self, queue: &mut Queue, wal: &TrafficWal) -> Result<(), WalError> {
        if self.reports.len() >= 2 {
            // A sum that cannot fit the local dictionary must never wrap,
            // nor may a configured small frame limit prevent ordinary relay.
            match Page::pack(&self.reports) {
                Ok(page) => {
                    let first = page.first;
                    let last = page.last;
                    let entry = Entry::Page(page);
                    if entry.disk_len() <= wal.config.max_frame_len {
                        for r in &self.reports {
                            queue.remove(&r.seq_id);
                        }
                        queue.insert(first, StoredBatch { entry, sent: false });
                        debug_assert!(first < last);
                    }
                }
                Err(WalError::Full(_)) => {}
                Err(e) => return Err(e),
            }
        }
        *self = Self::new();
        Ok(())
    }
}

impl TrafficWal {
    /// Fold the unsealed tail once on reconnect. This is solely grouping
    /// for delivery. Even a report written just before reconnect retains
    /// its own timestamp and receipt key. Sent entries remain immutable.
    pub(crate) fn seal_replay_tail(&self) -> Result<(), WalError> {
        let mut inner = super::lock(&self.inner)?;
        let mut has_page = false;
        let mut loose = Vec::new();
        for (&seq, stored) in &inner.batches {
            match &stored.entry {
                Entry::Page(_) => has_page = true,
                Entry::Single(_) if !stored.sent => loose.push(seq),
                Entry::Single(_) => {}
            }
        }
        if !loose.is_empty() && (has_page || loose.len() >= 8) {
            self.archive(&mut inner, &loose)?;
        }
        Ok(())
    }

    pub(super) fn archive(
        &self,
        inner: &mut WalInner,
        eligible: &[u64],
    ) -> Result<CompactionOutcome, WalError> {
        let mut queue = inner.batches.clone();
        let mut run = Run::new();
        let mut preceding = None;
        for (&seq, stored) in &inner.batches {
            if stored.sent || eligible.binary_search(&seq).is_err() {
                run.finish(&mut queue, self)?;
                preceding = match &stored.entry {
                    Entry::Page(page) if !stored.sent => Some(page),
                    _ => None,
                };
                continue;
            }
            let Some(report) = stored.entry.single() else {
                continue;
            };
            if let Some(page) = preceding.take()
                && page.item_count() + report.items.len() <= MAX_TRAFFIC_ITEMS
                && page.bytes + report_size(report) <= PAGE_BYTES
                && page.node == report.node_id
            {
                run.items = page.item_count();
                run.bytes = page.bytes;
                run.reports = page.unpack()?.reports;
            }
            if !run.fits(report) {
                run.finish(&mut queue, self)?;
            }
            if run.fits(report) {
                run.add(report);
            }
        }
        run.finish(&mut queue, self)?;
        if queue.len() >= inner.batches.len() {
            return Ok(CompactionOutcome::default());
        }
        let next = inner.next_seq_id;
        let reduction = inner.batches.len() - queue.len();
        self.rewrite(inner, &queue, next)?;
        inner.batches = queue;
        Ok(CompactionOutcome {
            packed_slots: reduction,
        })
    }
}
