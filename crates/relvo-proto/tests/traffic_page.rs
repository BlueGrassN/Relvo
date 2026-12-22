//! Independent protobuf vectors for traffic telemetry. Use the published tag
//! numbers directly so an encoder and decoder drifting together will fail.

use relvo_proto::Message;
use relvo_proto::v1::{
    ControlEnvelope, LegRole, TrafficBatchAck, TrafficBatchReport, TrafficDeltaItem,
    TrafficPageFrame, control_envelope::Payload,
};

#[test]
fn interface_telemetry_distinguishes_idle_from_unavailable() {
    // ControlEnvelope.node_metrics (24), totals (11, 12), validity (19), epoch (20).
    // Default numeric fields are elided, including a measured zero.
    for (wire, valid, epoch, rx, tx) in [
        (&[0xc2, 1, 0][..], false, 0, 0, 0),
        (&[0xc2, 1, 6, 0x98, 1, 1, 0xa0, 1, 1][..], true, 1, 0, 0),
        (
            &[
                0xc2, 1, 15, 0x58, 100, 0x60, 0xc8, 1, 0x98, 1, 1, 0xa0, 1, 0x81, 0x80, 0x80, 0x80,
                0x10,
            ][..],
            true,
            4_294_967_297,
            100,
            200,
        ),
    ] {
        let frame = ControlEnvelope::decode(wire).expect("telemetry vector");
        assert_eq!(frame.encode_to_vec(), wire);
        let Some(Payload::NodeMetrics(sample)) = frame.payload else {
            panic!("expected an interface reading");
        };
        assert_eq!(sample.interface_counters_valid, valid);
        assert_eq!(sample.interface_counter_epoch, epoch);
        assert_eq!(
            (sample.nic_rx_bytes_total, sample.nic_tx_bytes_total),
            (rx, tx)
        );
    }
}

// Both batches use one node, nonconsecutive sequence numbers and opposite
// traffic directions. Keep the generated and sampled timestamps independent.
const FIRST: &[u8] = &[
    0x0a, 1, b'N', 0x10, 7, 0x18, 120, 0x22, 16, 0x0a, 1, b'A', 0x12, 1, b'B', 0x18, 1, 0x20, 17,
    0x30, 19, 0x40, 2, 0x48, 100,
];
const SECOND: &[u8] = &[
    0x0a, 1, b'N', 0x10, 9, 0x18, 121, 0x22, 16, 0x0a, 1, b'A', 0x12, 1, b'B', 0x18, 3, 0x28, 11,
    0x38, 13, 0x40, 3, 0x48, 101,
];

fn reports() -> Vec<TrafficBatchReport> {
    let first = TrafficDeltaItem {
        rule_id: "A".into(),
        user_id: "B".into(),
        leg_role: LegRole::Ingress.into(),
        raw_in: 17,
        wire_rx: 19,
        diag_bytes: 2,
        period_hour_unix: 100,
        ..Default::default()
    };
    let second = TrafficDeltaItem {
        rule_id: "A".into(),
        user_id: "B".into(),
        leg_role: LegRole::Egress.into(),
        raw_out: 11,
        wire_tx: 13,
        diag_bytes: 3,
        period_hour_unix: 101,
        ..Default::default()
    };
    vec![
        TrafficBatchReport {
            node_id: "N".into(),
            seq_id: 7,
            reported_at_unix: 120,
            items: vec![first],
        },
        TrafficBatchReport {
            node_id: "N".into(),
            seq_id: 9,
            reported_at_unix: 121,
            items: vec![second],
        },
    ]
}

// Python zlib level 9 over 66 canonical protobuf bytes. The stream keys use
// UTC hour 1. Boundaries [7,1,2,1] retain the sequence gap, observations start
// at seconds 100 and 101, and signed report deltas [3721,-1] reverse the clock.
const PAGE: &[u8] = &[
    0xca, 0x0c, 0x4b, 0x0a, 0x43, 0x78, 0xda, 0xe3, 0x62, 0xf4, 0x13, 0x12, 0xe0, 0x62, 0x74, 0x14,
    0x62, 0x74, 0x92, 0x60, 0x54, 0x10, 0x34, 0x10, 0x76, 0x60, 0xf2, 0x60, 0x84, 0x8b, 0x30, 0x6b,
    0x70, 0x5b, 0xf0, 0x3a, 0x30, 0x7b, 0x30, 0x4a, 0xb1, 0xb0, 0x33, 0x32, 0x31, 0x2a, 0xf1, 0x31,
    0xa4, 0x08, 0x32, 0x08, 0x33, 0x30, 0x31, 0xa6, 0x32, 0x70, 0x33, 0xf0, 0x32, 0x6b, 0x31, 0x4f,
    0xb2, 0x62, 0x04, 0x00, 0xd6, 0x9e, 0x06, 0x75, 0x10, 0x42, 0x18, 0x02, 0x20, 0x02,
];

#[test]
fn compressed_page_preserves_records_and_the_independent_extension_map() {
    let mut expected = reports();
    expected[0].reported_at_unix = 3721;
    expected[1].reported_at_unix = 3720;
    for report in &mut expected {
        report.items[0].period_hour_unix += 3600;
    }
    let envelope = ControlEnvelope::decode(PAGE).expect("compressed envelope");
    let Some(Payload::TrafficPageFrame(frame)) = envelope.payload.as_ref() else {
        panic!("expected a compressed page");
    };
    assert_eq!(envelope.encode_to_vec(), PAGE);
    assert_eq!(frame.decoded_bytes, 66);
    assert_eq!((frame.report_count, frame.item_count), (2, 2));
    assert_eq!(frame.unpack().expect("golden columns").reports, expected);
    let sent = TrafficPageFrame::pack(&expected).expect("pack");
    assert_eq!(sent.decoded_bytes, frame.decoded_bytes);
    assert_eq!(sent.unpack().expect("native columns").reports, expected);
    let mut wire = PAGE.to_vec();
    // Field 200 remains a separate map. Its presence must not replace the page.
    wire.extend_from_slice(&[0xc2, 0x0c, 6, 0x0a, 1, b'x', 0x12, 1, 7]);
    let extended = ControlEnvelope::decode(wire.as_slice()).expect("page and metadata");
    assert_eq!(extended.payload, envelope.payload);
    assert_eq!(extended.pro_extensions["x"], [7]);
}

#[test]
fn compressed_page_rejects_inconsistent_sizes_counts_and_extra_streams() {
    let golden = TrafficPageFrame::decode(&PAGE[3..]).expect("frame");
    let mut frame = golden.clone();
    frame.report_count = 1;
    assert!(frame.unpack().is_err());
    frame.clone_from(&golden);
    frame.item_count = 3;
    assert!(frame.unpack().is_err());
    frame.clone_from(&golden);
    frame.decoded_bytes = 65;
    assert!(frame.unpack().is_err());
    frame.decoded_bytes = 2 * 1024 * 1024 + 1;
    assert!(frame.unpack().is_err());
    frame.clone_from(&golden);
    frame.zlib_columns.extend_from_slice(&golden.zlib_columns);
    assert!(frame.unpack().is_err());
    frame.clone_from(&golden);
    frame.zlib_columns.pop();
    assert!(frame.unpack().is_err());
}

#[test]
fn single_report_and_page_receipt_keep_their_own_tags_and_correlation() {
    for (batch, expected) in [FIRST, SECOND].into_iter().zip(reports()) {
        let wire = [&[0xb2, 0x01, 25][..], batch].concat();
        let single = ControlEnvelope::decode(wire.as_slice()).expect("single envelope");
        assert_eq!(single.payload, Some(Payload::TrafficBatchReport(expected)));
        assert_eq!(single.encode_to_vec(), wire);
    }

    // reply_to=P, field 23, first sequence=7, total items=2.
    let ack = [0x22, 1, b'P', 0xba, 0x01, 4, 0x08, 7, 0x10, 2];
    let receipt = ControlEnvelope::decode(&ack[..]).expect("receipt");
    assert_eq!(receipt.reply_to, "P");
    assert_eq!(
        receipt.payload,
        Some(Payload::TrafficBatchAck(TrafficBatchAck {
            seq_id: 7,
            accepted_items: 2,
            ..Default::default()
        }))
    );
    assert_eq!(receipt.encode_to_vec(), ack);
}
