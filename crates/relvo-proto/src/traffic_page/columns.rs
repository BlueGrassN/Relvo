//! Checked, lossless projection. An aggregate alone would lose time
//! boundaries and the direction of independently accounted observations.
use super::{MAX_TRAFFIC_ITEMS, PAGE_BYTES, PageError, ROW};
use crate::Message;
use crate::v1::{TrafficBatchPage, TrafficBatchReport, TrafficDeltaItem, TrafficPageColumns};
use std::collections::{HashMap, HashSet};

fn key(item: &TrafficDeltaItem, hour: i64) -> (&str, &str, i32, i64) {
    (&item.rule_id, &item.user_id, item.leg_role, hour)
}

impl TrafficPageColumns {
    pub(super) fn fold(reports: &[TrafficBatchReport]) -> Result<Self, PageError> {
        let first = reports.first().ok_or(PageError::Invalid)?;
        if first.node_id.is_empty() || reports.len() > MAX_TRAFFIC_ITEMS {
            return Err(PageError::Invalid);
        }
        let mut keys = HashMap::new();
        let mut columns = Self {
            node: first.node_id.clone(),
            ..Default::default()
        };
        let (mut seq, mut time, mut bytes) = (0, 0, 0);
        for report in reports {
            if report.node_id != columns.node
                || report.items.is_empty()
                || report.reported_at_unix <= 0
            {
                return Err(PageError::Invalid);
            }
            if report.items.len() > MAX_TRAFFIC_ITEMS - columns.observations.len() / ROW {
                return Err(PageError::Capacity);
            }
            bytes += super::report_size(report);
            if bytes > PAGE_BYTES {
                return Err(PageError::Capacity);
            }
            let step = report
                .seq_id
                .checked_sub(seq)
                .filter(|d| *d > 0)
                .ok_or(PageError::Invalid)?;
            columns.boundaries.extend([step, report.items.len() as u64]);
            columns.time_deltas.push(
                report
                    .reported_at_unix
                    .checked_sub(time)
                    .ok_or(PageError::Invalid)?,
            );
            seq = report.seq_id;
            time = report.reported_at_unix;
            for item in &report.items {
                if item.period_hour_unix <= 0 || item.rule_id.is_empty() {
                    return Err(PageError::Invalid);
                }
                let hour = item.period_hour_unix / 3600;
                let index = *keys.entry(key(item, hour)).or_insert_with(|| {
                    let j = columns.streams.len();
                    columns.streams.push(TrafficDeltaItem {
                        rule_id: item.rule_id.clone(),
                        user_id: item.user_id.clone(),
                        leg_role: item.leg_role,
                        period_hour_unix: hour,
                        ..Default::default()
                    });
                    j
                });
                for (sum, n) in counters(&mut columns.streams[index], item) {
                    *sum = sum.checked_add(n).ok_or(PageError::Capacity)?;
                }
                columns.observations.extend([
                    index as u64,
                    (item.period_hour_unix % 3600).cast_unsigned(),
                    item.raw_in,
                    item.raw_out,
                    item.wire_rx,
                    item.wire_tx,
                    item.diag_bytes,
                ]);
            }
        }
        Ok(columns)
    }

    pub(super) fn expand(self) -> Result<TrafficBatchPage, PageError> {
        // The bounded layout scan has verified the lengths before prost.
        let mut totals = self.streams;
        unique(&totals)?;
        let mut next_stream = 0;
        let mut next_row = self.observations.as_chunks::<ROW>().0.iter();
        let mut last = 0_u64;
        let mut time = 0_i64;
        let mut left = PAGE_BYTES;
        let mut page = TrafficBatchPage::default();
        for (frame, delta) in self
            .boundaries
            .as_chunks::<2>()
            .0
            .iter()
            .zip(self.time_deltas)
        {
            let count = usize::try_from(frame[1]).map_err(|_| PageError::Invalid)?;
            last = last.checked_add(frame[0]).ok_or(PageError::Invalid)?;
            time = time.checked_add(delta).ok_or(PageError::Invalid)?;
            if frame[0] == 0
                || time <= 0
                || count == 0
                || count > next_row.len()
                || self.node.len() > left
            {
                return Err(PageError::Invalid);
            }
            let mut report = TrafficBatchReport {
                node_id: self.node.clone(),
                seq_id: last,
                reported_at_unix: time,
                items: Vec::with_capacity(count),
            };
            // Bound even a single long string repeated by many references
            // before creating any more copies. Check full framing below.
            left -= self.node.len();
            for row in next_row.by_ref().take(count) {
                let index = usize::try_from(row[0]).map_err(|_| PageError::Invalid)?;
                if index > next_stream {
                    return Err(PageError::Invalid);
                }
                if index == next_stream {
                    next_stream += 1;
                }
                let stream = totals.get_mut(index).ok_or(PageError::Invalid)?;
                let item = restore(stream, row, left)?;
                left = left
                    .checked_sub(item.encoded_len())
                    .ok_or(PageError::Capacity)?;
                report.items.push(item);
            }
            page.reports.push(report);
        }
        if next_row.len() != 0
            || next_stream != totals.len()
            || totals
                .iter()
                .any(|s| s.raw_in | s.raw_out | s.wire_rx | s.wire_tx | s.diag_bytes != 0)
            || page.encoded_len() > PAGE_BYTES
        {
            return Err(PageError::Invalid);
        }
        Ok(page)
    }
}

fn unique(totals: &[TrafficDeltaItem]) -> Result<(), PageError> {
    let mut seen = HashSet::new();
    for item in totals {
        if item.period_hour_unix < 0
            || item.rule_id.is_empty()
            || !seen.insert(key(item, item.period_hour_unix))
        {
            return Err(PageError::Invalid);
        }
    }
    Ok(())
}

fn restore(
    stream: &mut TrafficDeltaItem,
    row: &[u64; ROW],
    left: usize,
) -> Result<TrafficDeltaItem, PageError> {
    if row[1] >= 3600 || stream.rule_id.len() + stream.user_id.len() > left {
        return Err(PageError::Invalid);
    }
    let at = stream
        .period_hour_unix
        .checked_mul(3600)
        .and_then(|h| h.checked_add(row[1].cast_signed()))
        .filter(|t| *t > 0)
        .ok_or(PageError::Invalid)?;
    let item = TrafficDeltaItem {
        raw_in: row[2],
        raw_out: row[3],
        wire_rx: row[4],
        wire_tx: row[5],
        diag_bytes: row[6],
        period_hour_unix: at,
        ..stream.clone()
    };
    for (sum, n) in counters(stream, &item) {
        *sum = sum.checked_sub(n).ok_or(PageError::Invalid)?;
    }
    Ok(item)
}

fn counters<'a>(sum: &'a mut TrafficDeltaItem, i: &TrafficDeltaItem) -> [(&'a mut u64, u64); 5] {
    [
        (&mut sum.raw_in, i.raw_in),
        (&mut sum.raw_out, i.raw_out),
        (&mut sum.wire_rx, i.wire_rx),
        (&mut sum.wire_tx, i.wire_tx),
        (&mut sum.diag_bytes, i.diag_bytes),
    ]
}
