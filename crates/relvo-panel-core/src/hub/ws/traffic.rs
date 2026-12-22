//! Limit repeated traffic items and compressed payloads before prost
//! allocations. Never decompress during the unauthenticated WS read.
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use relvo_proto::v1::TrafficPageFrame;

const PAGE: u32 = 201;
const REPORT: u32 = 22;
const ITEMS_FIELD: u32 = 4;

pub(super) fn bounded(bytes: &[u8]) -> bool {
    visit(bytes).is_some()
}

fn delimited<'a>(bytes: &mut &'a [u8], wire: WireType) -> Option<&'a [u8]> {
    if wire != WireType::LengthDelimited {
        return None;
    }
    let len = usize::try_from(decode_varint(bytes).ok()?).ok()?;
    let (field, tail) = bytes.split_at_checked(len)?;
    *bytes = tail;
    Some(field)
}

fn visit(mut bytes: &[u8]) -> Option<()> {
    let mut reports = relvo_proto::MAX_TRAFFIC_ITEMS;
    let mut items = relvo_proto::MAX_TRAFFIC_ITEMS;
    let mut payload = false;
    let mut page = false;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).ok()?;
        // A protobuf oneof may overwrite another occurrence or merge two
        // messages. Never accept such a splice involving an archive. Header
        // metadata and the independent extension map remain valid.
        if matches!(tag, 10..=39 | PAGE) {
            if page || (payload && tag == PAGE) {
                return None;
            }
            payload = true;
        }
        match tag {
            PAGE => {
                page = true;
                if !TrafficPageFrame::bounded_wire(delimited(&mut bytes, wire)?) {
                    return None;
                }
            }
            REPORT => {
                reports = reports.checked_sub(1)?;
                let mut report = delimited(&mut bytes, wire)?;
                while !report.is_empty() {
                    let (field, kind) = decode_key(&mut report).ok()?;
                    if field == ITEMS_FIELD {
                        items = items.checked_sub(1)?;
                        delimited(&mut report, kind)?;
                    } else {
                        skip_field(kind, field, &mut report, DecodeContext::default()).ok()?;
                    }
                }
            }
            _ => skip_field(wire, tag, &mut bytes, DecodeContext::default()).ok()?,
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::bounded;
    use prost::Message;
    use relvo_proto::{
        MAX_TRAFFIC_ITEMS as LIMIT,
        v1::{
            ControlEnvelope, Heartbeat, TrafficBatchReport, TrafficDeltaItem, TrafficPageFrame,
            control_envelope::Payload,
        },
    };

    fn frame(payload: Payload) -> Vec<u8> {
        ControlEnvelope {
            msg_id: "ordinary-header".into(),
            payload: Some(payload),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn collections_are_limited_before_decoding() {
        let report = |n| TrafficBatchReport {
            node_id: "node".into(),
            seq_id: 1,
            reported_at_unix: 1,
            items: vec![
                TrafficDeltaItem {
                    rule_id: "rule".into(),
                    period_hour_unix: 1,
                    ..Default::default()
                };
                n
            ],
        };
        let heartbeat = frame(Payload::Heartbeat(Heartbeat::default()));
        assert!(bounded(&heartbeat));
        let single = frame(Payload::TrafficBatchReport(report(LIMIT)));
        assert!(bounded(&single));
        assert!(!bounded(&frame(Payload::TrafficBatchReport(report(
            LIMIT + 1
        )))));
        let mut sum = single.clone();
        sum.extend(frame(Payload::TrafficBatchReport(report(1))));
        assert!(!bounded(&sum));
        let original = TrafficPageFrame::pack(&[report(LIMIT)]).unwrap();
        let mut excess = original.clone();
        excess.item_count += 1;
        assert!(!bounded(&frame(Payload::TrafficPageFrame(excess))));
        let bytes = frame(Payload::TrafficPageFrame(original));
        assert!(bounded(&bytes));
        for payload in [&heartbeat, &single, &bytes] {
            assert!(!bounded(&[bytes.as_slice(), payload].concat()));
            assert!(!bounded(&[payload.as_slice(), &bytes].concat()));
        }
        assert!(!bounded(&bytes[..bytes.len() - 1]));
        let mut with_extension = bytes;
        with_extension.extend_from_slice(&[0xc2, 0x0c, 6, 0x0a, 1, b'x', 0x12, 1, 7]);
        assert!(bounded(&with_extension));
        // A nested report from a different revision is not a frame.
        assert!(!bounded(&[0xca, 0x0c, 5, 10, 3, 10, 1, b'n']));
    }
}
