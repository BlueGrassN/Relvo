use relvo_transport::frame::{
    DEFAULT_HOP_TTL, FrameCmd, MAX_UDP_DGRAM_LEN, RvFrameHeader, read_header,
    udp_mux::{self, Op, Packet},
    write_header, write_udp_dgram,
};
use std::io::ErrorKind;
use uuid::Uuid;

fn header(cmd: FrameCmd) -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        hop_ttl: DEFAULT_HOP_TTL,
        rule_id: Uuid::from_u128(1),
        cmd,
        remaining_hops: vec![],
        target: "example.test:53".into(),
        grant: None,
    }
}

#[tokio::test]
async fn command_is_distinct_and_legacy_bytes_are_unchanged() {
    let mut old = vec![];
    write_header(&mut old, &header(FrameCmd::UdpStream))
        .await
        .unwrap();
    let mut new = vec![];
    write_header(&mut new, &header(FrameCmd::UdpMux))
        .await
        .unwrap();
    assert_eq!(old[21], 2);
    old[21] = 3;
    assert_eq!(old, new);
    assert_eq!(
        read_header(&mut new.as_slice()).await.unwrap(),
        header(FrameCmd::UdpMux)
    );
    let mut datagram = vec![];
    write_udp_dgram(&mut datagram, b"abc").await.unwrap();
    assert_eq!(datagram, b"\0\x03abc");
    let mut empty = header(FrameCmd::UdpMux);
    empty.target.clear();
    assert!(write_header(&mut vec![], &empty).await.is_err());
}

#[tokio::test]
async fn explicit_ack_and_bounded_associations() {
    let mut buf = vec![];
    udp_mux::ready(&mut buf).await.unwrap();
    assert_eq!(buf, b"RVUM\x01");
    let cases = [
        (Op::Open, 1, b"a".as_slice()),
        (Op::Data, 2, b""),
        (Op::Reply, u64::MAX, b"x"),
        (Op::Close, 3, b""),
    ];
    for (op, id, payload) in cases {
        udp_mux::write(&mut buf, op, id, payload).await.unwrap();
    }
    let mut stream = buf.as_slice();
    udp_mux::require_ready(&mut stream).await.unwrap();
    assert_eq!(&stream[..12], &[1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, b'a']);
    for (op, id, payload) in cases {
        assert_eq!(
            udp_mux::read(&mut stream).await.unwrap(),
            Some(Packet {
                op,
                id,
                payload: payload.into()
            })
        );
    }
    assert!(udp_mux::read(&mut stream).await.unwrap().is_none());
    for mut unsupported in [b"".as_slice(), b"RVUM", b"RVUM\x02", b"\0\x03abc"] {
        assert!(udp_mux::require_ready(&mut unsupported).await.is_err());
    }
}

#[tokio::test]
async fn rejects_malformed_partial_and_oversized_frames() {
    let mut buf = vec![];
    udp_mux::write(&mut buf, Op::Reply, 3, b"abc")
        .await
        .unwrap();
    for end in 1..buf.len() {
        assert_eq!(
            udp_mux::read(&mut &buf[..end]).await.unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }
    for (index, value) in [(0, 0), (0, 5), (0, 4), (8, 0)] {
        let mut wire = buf.clone();
        wire[index] = value;
        assert_eq!(
            udp_mux::read(&mut wire.as_slice())
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }
    buf[9..11].copy_from_slice(&[255, 255]);
    assert_eq!(
        udp_mux::read(&mut buf.as_slice()).await.unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    let mut wire = vec![];
    assert!(udp_mux::write(&mut wire, Op::Open, 0, b"").await.is_err());
    assert!(
        udp_mux::write(&mut wire, Op::Close, 1, b"bad")
            .await
            .is_err()
    );
    assert!(
        udp_mux::write(&mut wire, Op::Data, 1, &vec![0; MAX_UDP_DGRAM_LEN + 1])
            .await
            .is_err()
    );
    assert_eq!(wire, Vec::<u8>::new());
    let payload = vec![42; MAX_UDP_DGRAM_LEN];
    udp_mux::write(&mut wire, Op::Data, 2, &payload)
        .await
        .unwrap();
    assert_eq!(
        udp_mux::read(&mut wire.as_slice())
            .await
            .unwrap()
            .unwrap()
            .payload,
        payload
    );
}
