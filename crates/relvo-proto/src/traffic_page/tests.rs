#![cfg(test)]
//! Independent corruption checks before the receiver can issue a receipt.
use super::*;
use crate::v1::TrafficDeltaItem;

fn original() -> Vec<TrafficBatchReport> {
    [1, 3]
        .into_iter()
        .map(|seq_id| TrafficBatchReport {
            node_id: "node".into(),
            seq_id,
            reported_at_unix: 7200,
            items: vec![TrafficDeltaItem {
                rule_id: "rule".into(),
                raw_in: seq_id,
                period_hour_unix: 3601,
                ..Default::default()
            }],
        })
        .collect()
}

fn frame(raw: &[u8]) -> TrafficPageFrame {
    let mut writer = ZlibEncoder::new(Vec::new(), Compression::fast());
    writer.write_all(raw).unwrap();
    TrafficPageFrame {
        zlib_columns: writer.finish().unwrap(),
        decoded_bytes: u32::try_from(raw.len()).unwrap(),
        report_count: 2,
        item_count: 2,
    }
}

fn reject(change: impl FnOnce(&mut TrafficPageColumns)) {
    let mut columns = TrafficPageColumns::fold(&original()).unwrap();
    change(&mut columns);
    let bad = frame(&columns.encode_to_vec());
    assert!(bad.unpack().is_err());
    assert!(TrafficPageFrame::recover(&bad.zlib_columns).is_err());
}

#[test]
fn inconsistent_boundaries_timestamps_or_dictionary_cannot_be_reported() {
    reject(|c| c.node.clear());
    reject(|c| c.streams[0].rule_id.clear());
    reject(|c| c.boundaries[0] = 0);
    reject(|c| c.boundaries[1] = 0);
    reject(|c| c.boundaries[2] = 0);
    reject(|c| c.boundaries[2] = u64::MAX);
    reject(|c| c.boundaries[3] = 2);
    reject(|c| c.boundaries.push(1));
    reject(|c| c.time_deltas[1] = i64::MAX);
    reject(|c| c.time_deltas[0] = -1);
    reject(|c| c.streams[0].period_hour_unix = i64::MAX);
    reject(|c| c.observations[0] = u64::MAX);
    reject(|c| c.observations[1] = 3600);
    reject(|c| c.observations[2] = u64::MAX);
    reject(|c| c.observations.push(0));
    reject(|c| c.streams[0].wire_tx += 1);
    reject(|c| c.streams.push(c.streams[0].clone()));
    reject(|c| {
        c.streams.push(TrafficDeltaItem {
            rule_id: "hidden".into(),
            ..Default::default()
        });
    });
    reject(|c| {
        c.streams.push(TrafficDeltaItem {
            rule_id: "second".into(),
            ..Default::default()
        });
        c.observations[0] = 1;
    });
    reject(|c| c.streams[0].user_id = "u".repeat(PAGE_BYTES / 2));
}

#[test]
fn frame_lengths_counter_limits_and_spliced_nodes_are_rejected() {
    let good = TrafficPageFrame::pack(&original()).unwrap();
    let encoded = good.encode_to_vec();
    assert!(TrafficPageFrame::bounded_wire(&encoded));
    for n in 0..encoded.len() {
        assert!(!TrafficPageFrame::bounded_wire(&encoded[..n]));
    }
    for suffix in [vec![32, 2], vec![0], encoded.clone()] {
        assert!(!TrafficPageFrame::bounded_wire(
            &[encoded.clone(), suffix].concat()
        ));
    }
    let mut columns = TrafficPageColumns::fold(&original())
        .unwrap()
        .encode_to_vec();
    columns.extend([10, 1, b'n']);
    assert!(frame(&columns).unpack().is_err());
    let bad = frame(&vec![0; BLOCK_BYTES + 1]);
    assert!(TrafficPageFrame::recover(&bad.zlib_columns).is_err());
    let mut truncated = bad;
    truncated.decoded_bytes = 100;
    assert!(truncated.unpack().is_err());
    let mut oversized = good.clone();
    oversized.zlib_columns.resize(BLOCK_BYTES + 1, 0);
    assert!(!TrafficPageFrame::bounded_wire(&oversized.encode_to_vec()));
    assert!(oversized.unpack().is_err());
    let mut sum = good;
    sum.decoded_bytes += 1;
    assert!(sum.unpack().is_err());
    let mut reports = original();
    reports[1].node_id.push('x');
    assert!(TrafficPageFrame::pack(&reports).is_err());
    let mut reports = original();
    reports.swap(0, 1);
    assert!(TrafficPageFrame::pack(&reports).is_err());
    assert!(TrafficPageFrame::pack(&[]).is_err());
}

#[test]
fn maximum_page_is_valid_and_an_extra_observation_never_fits() {
    let mut rows = original();
    rows.truncate(1);
    let sample = rows[0].items[0].clone();
    rows[0].items.resize(MAX_TRAFFIC_ITEMS, sample.clone());
    let frame = TrafficPageFrame::pack(&rows).unwrap();
    assert_eq!(frame.unpack().unwrap().reports, rows);
    rows[0].items.push(sample);
    assert_eq!(TrafficPageFrame::pack(&rows), Err(PageError::Capacity));
}
