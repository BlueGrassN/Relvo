//! Merge live and retired writers for one sampling pass. Distinct drains
//! can have identical timestamps and must keep separate billing boundaries.

use std::collections::BTreeMap;

use relvo_proto::v1::TrafficDeltaItem;

pub(super) fn merge_writers(items: Vec<TrafficDeltaItem>) -> Vec<TrafficDeltaItem> {
    let mut grouped = BTreeMap::new();
    for item in items {
        let key = (
            item.period_hour_unix,
            item.rule_id.clone(),
            item.user_id.clone(),
            item.leg_role,
        );
        grouped
            .entry(key)
            .and_modify(|entry: &mut TrafficDeltaItem| {
                entry.raw_in = entry.raw_in.saturating_add(item.raw_in);
                entry.raw_out = entry.raw_out.saturating_add(item.raw_out);
                entry.wire_rx = entry.wire_rx.saturating_add(item.wire_rx);
                entry.wire_tx = entry.wire_tx.saturating_add(item.wire_tx);
                entry.diag_bytes = entry.diag_bytes.saturating_add(item.diag_bytes);
            })
            .or_insert(item);
    }
    grouped.into_values().collect()
}

pub(crate) fn sample_bytes<'a>(items: impl Iterator<Item = &'a TrafficDeltaItem>) -> u64 {
    items.fold(0_u64, |acc, item| {
        acc.saturating_add(item.raw_in)
            .saturating_add(item.raw_out)
            .saturating_add(item.wire_rx)
            .saturating_add(item.wire_tx)
            .saturating_add(item.diag_bytes)
    })
}
