use relvo_public_identity_wire::{
    Direction::{AgentToPanel, PanelToAgent},
    FormatError, FrameReader, IdentityRecord, WireOrder, check_challenge_distance, decode_frame,
    encode_frame,
};

fn hello(ta: u64) -> IdentityRecord {
    IdentityRecord::AgentHello {
        na: [0x11; 32],
        ta,
        node: [0x22; 16],
    }
}

fn samples() -> [IdentityRecord; 4] {
    [
        hello(1),
        IdentityRecord::PanelProof {
            np: [0x33; 32],
            tp: 128,
            p: [0x44; 64],
        },
        IdentityRecord::NodeProof { a: [0x55; 64] },
        IdentityRecord::IdentityResult { r: [0x66; 64] },
    ]
}

// Independent literal protobuf bytes for the four typed samples, not signatures.
fn byte_samples() -> [Vec<u8>; 4] {
    [
        [
            &[0x00, 0x38, 0x0a, 0x36, 0x0a, 0x20][..],
            &[0x11; 32],
            &[0x10, 0x01, 0x1a, 0x10],
            &[0x22; 16],
        ]
        .concat(),
        [
            &[0x00, 0x69, 0x12, 0x67, 0x0a, 0x20][..],
            &[0x33; 32],
            &[0x10, 0x80, 0x01, 0x1a, 0x40],
            &[0x44; 64],
        ]
        .concat(),
        [&[0x00, 0x44, 0x1a, 0x42, 0x0a, 0x40][..], &[0x55; 64]].concat(),
        [&[0x00, 0x44, 0x22, 0x42, 0x0a, 0x40][..], &[0x66; 64]].concat(),
    ]
}

#[test]
fn four_exact_frames_round_trip_deterministically() {
    for (record, bytes) in samples().iter().zip(byte_samples()) {
        assert_eq!(encode_frame(record).unwrap(), bytes);
        let decoded = decode_frame(&bytes).unwrap();
        assert!(&decoded == record);
        assert_eq!(encode_frame(&decoded).unwrap(), bytes);
    }
}

#[test]
fn every_split_is_incomplete_until_the_whole_record_arrives() {
    for (record, bytes) in samples().iter().zip(byte_samples()) {
        for split in 1..bytes.len() {
            let (mut first, mut rest) = bytes.split_at(split);
            let mut reader = FrameReader::default();
            assert!(reader.read_next(&mut first).unwrap().is_none());
            assert_eq!(first, []);
            assert!(reader.read_next(&mut rest).unwrap().as_ref() == Some(record));
            assert_eq!(rest, []);
            assert_eq!(reader.end_of_bytes(), Ok(()));
            assert!(decode_frame(&bytes[..split]).is_err());
        }
    }
}

#[test]
fn joined_plaintext_retains_its_suffix_and_rejects_half_a_final_frame() {
    // Framing of two Agent-direction messages only, not a four-step handshake.
    let vectors = byte_samples();
    let joined = [&vectors[0][..], &vectors[2], &[0x00]].concat();
    assert!(decode_frame(&joined).is_err());
    let mut remaining = joined.as_slice();
    let mut reader = FrameReader::default();
    assert!(reader.read_next(&mut remaining).unwrap().as_ref() == Some(&samples()[0]));
    assert_eq!(remaining, &joined[vectors[0].len()..]);
    assert!(reader.read_next(&mut remaining).unwrap().as_ref() == Some(&samples()[2]));
    assert_eq!(remaining, &[0x00]);
    assert!(reader.read_next(&mut remaining).unwrap().is_none());
    assert_eq!(reader.end_of_bytes(), Err(FormatError::Truncated));
}

#[test]
fn prefix_checked_before_body_and_reader_rejects_reuse_after_error() {
    for prefix in [[0, 0], [1, 1], [0xff, 0xff]] {
        let chunk = [prefix[0], prefix[1], 0x33];
        let mut input = chunk.as_slice();
        let mut reader = FrameReader::default();
        assert_eq!(
            reader.read_next(&mut input).err(),
            Some(FormatError::Length)
        );
        assert_eq!(input, &[0x33]);
        let ordinary = byte_samples();
        assert_eq!(
            reader.read_next(&mut ordinary[0].as_slice()).err(),
            Some(FormatError::Closed)
        );
        assert_eq!(reader.end_of_bytes(), Err(FormatError::Closed));
    }
    // 256 is admissible as a declared length, not as a record with no body.
    let mut reader = FrameReader::default();
    let mut maximum = [1_u8, 0].as_slice();
    assert!(reader.read_next(&mut maximum).unwrap().is_none());
    assert_eq!(reader.end_of_bytes(), Err(FormatError::Truncated));
}

fn frame(body: &[u8]) -> Vec<u8> {
    [&u16::try_from(body.len()).unwrap().to_be_bytes()[..], body].concat()
}

fn child(tag: u8, bytes: &[u8]) -> Vec<u8> {
    frame(&[&[tag, u8::try_from(bytes.len()).unwrap()][..], bytes].concat())
}

fn hello_fields(time_bytes: &[u8]) -> Vec<u8> {
    [
        &[0x0a, 32][..],
        &[0x11; 32],
        &[0x10],
        time_bytes,
        &[0x1a, 16],
        &[0x22; 16],
    ]
    .concat()
}

#[test]
fn missing_duplicate_unknown_reordered_nonminimal_and_extra_fields_are_not_delivered() {
    let fields = hello_fields(&[1]);
    let samples = byte_samples();
    let canonical = &samples[0];
    let proof = &samples[2];
    let duplicate_time = [&fields[..36], &[0x10, 1], &fields[36..]].concat();
    let reordered = [&fields[..34], &fields[36..], &fields[34..36]].concat();
    let long_length = [&[0x0a, 0xa0, 0x00][..], &fields[2..]].concat();
    let long_nested_tag = [&[0x8a, 0x00][..], &fields[1..]].concat();
    let two_arms = [&canonical[2..], &proof[2..]].concat();
    for bad in [
        Vec::new(),
        vec![0],
        frame(&[]),
        child(0x0a, &fields[..36]),
        child(0x0a, &fields[34..]),
        child(0x0a, &[&fields[..34], &fields[36..]].concat()),
        child(0x0a, &duplicate_time),
        child(0x0a, &reordered),
        child(0x0a, &[fields.as_slice(), &[0x20, 1]].concat()),
        child(0x2a, &fields),
        child(0x0a, &hello_fields(&[0x81, 0])),
        child(0x0a, &long_length),
        child(0x0a, &long_nested_tag),
        frame(&[&[0x8a, 0][..], &canonical[3..]].concat()),
        frame(&[&[0x0a, 0xb6, 0][..], &fields].concat()),
        frame(&two_arms),
        [canonical.as_slice(), &[0]].concat(),
        child(0x1a, &[&[0x0a, 63][..], &[0x55; 63]].concat()),
        child(0x22, &[]),
    ] {
        assert!(decode_frame(&bad).is_err());
    }
}

#[test]
fn typed_field_domains_and_shortest_time_encoding() {
    let ceiling = i64::MAX.unsigned_abs();
    for valid in [1, 127, 128, 16_383, 16_384, ceiling] {
        assert!(decode_frame(&encode_frame(&hello(valid)).unwrap()).unwrap() == hello(valid));
    }
    for value in [0, ceiling + 1, u64::MAX] {
        assert!(encode_frame(&hello(value)).is_err());
    }
    for fields in [
        hello_fields(&[0]),
        hello_fields(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 1]),
    ] {
        assert!(decode_frame(&child(0x0a, &fields)).is_err());
    }
    for record in [
        IdentityRecord::AgentHello {
            na: [0; 32],
            ta: 1,
            node: [0x22; 16],
        },
        IdentityRecord::AgentHello {
            na: [1; 32],
            ta: 1,
            node: [0; 16],
        },
        IdentityRecord::PanelProof {
            np: [0; 32],
            tp: 1,
            p: [0; 64],
        },
    ] {
        assert!(encode_frame(&record).is_err());
    }
}

#[test]
fn challenge_distance_checks_only_the_supplied_positive_integers() {
    for (peer, local) in [
        (1, 61),
        (61, 1),
        (170, 170),
        (i64::MAX.unsigned_abs() - 60, i64::MAX.unsigned_abs()),
    ] {
        assert_eq!(check_challenge_distance(peer, local), Ok(()));
    }
    for (peer, local) in [
        (1, 62),
        (62, 1),
        (1, i64::MAX.unsigned_abs()),
        (0, 1),
        (1, u64::MAX),
    ] {
        assert!(check_challenge_distance(peer, local).is_err());
    }
}

#[test]
fn wire_order_is_directional_terminal_and_never_a_proof_verifier() {
    let directions = [AgentToPanel, PanelToAgent, AgentToPanel, PanelToAgent];
    let records = samples();
    for stop in 0..=4 {
        let mut cursor = WireOrder::default();
        for (&side, record) in directions.iter().zip(&records).take(stop) {
            cursor.observe(side, record).unwrap();
        }
        assert_eq!(cursor.end_of_records().is_ok(), stop == 4);
    }
    for step in 0..4 {
        for (side, record) in [
            (directions[(step + 1) % 4], &records[step]),
            (directions[step], &records[(step + 2) % 4]),
        ] {
            let mut cursor = WireOrder::default();
            for i in 0..step {
                cursor.observe(directions[i], &records[i]).unwrap();
            }
            assert_eq!(cursor.observe(side, record), Err(FormatError::WrongOrder));
            assert_eq!(
                cursor.observe(directions[step], &records[step]),
                Err(FormatError::Closed)
            );
            assert_eq!(cursor.end_of_records(), Err(FormatError::Closed));
        }
    }
    let mut replay = WireOrder::default();
    replay.observe(AgentToPanel, &records[0]).unwrap();
    assert!(replay.observe(AgentToPanel, &records[0]).is_err());
    let mut repeated = WireOrder::default();
    repeated.observe(AgentToPanel, &records[0]).unwrap();
    let same_nonce = IdentityRecord::PanelProof {
        np: [0x11; 32],
        tp: 128,
        p: [0x44; 64],
    };
    assert_eq!(
        repeated.observe(PanelToAgent, &same_nonce),
        Err(FormatError::InvalidValue)
    );
    let mut tail = WireOrder::default();
    for (side, record) in directions.into_iter().zip(&records) {
        tail.observe(side, record).unwrap();
    }
    assert_eq!(
        tail.observe(PanelToAgent, &records[3]),
        Err(FormatError::Closed)
    );
    assert_eq!(tail.end_of_records(), Err(FormatError::Closed));
}
