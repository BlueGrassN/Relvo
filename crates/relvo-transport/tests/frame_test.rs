use std::io::ErrorKind;
use std::pin::Pin;
use std::task::{Context, Poll};

use relvo_transport::frame::{
    DEFAULT_HOP_TTL, FLAG_HAS_GRANT, FLAG_REVERSE_DIR, FrameCmd, FrameError, GrantAuth,
    MAX_GRANT_PROOF_LEN, MAX_REMAINING_HOPS, MAX_TARGET_LEN, MAX_UDP_DGRAM_LEN, NextHopSpec,
    RvFrameHeader, read_header, read_udp_dgram, write_header, write_udp_dgram,
};
use tokio::io::{AsyncWrite, AsyncWriteExt, duplex};
use uuid::Uuid;

const UDP_GRANT_WIRE: &[u8] = b"\
\x52\x56\x01\x05\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x01\
\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x01\x00\x03\x61\x3a\x31\x00\x03\x63\x3a\x33\
\x00\x03\x62\x3a\x32\
\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x00\x02\xde\xad";

fn tcp_header() -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        hop_ttl: DEFAULT_HOP_TTL,
        rule_id: Uuid::from_bytes([0x48; 16]),
        cmd: FrameCmd::TcpConnect,
        remaining_hops: vec![],
        target: "ExAmPlE.invalid:443".into(),
        grant: None,
    }
}

fn hop(id: u8, scheme_code: u8) -> NextHopSpec {
    NextHopSpec {
        next_node_id: Uuid::from_bytes([id; 16]),
        scheme_code,
        endpoint: "relay.invalid:443".into(),
        via_endpoint: None,
    }
}

async fn encode(header: &RvFrameHeader) -> Result<Vec<u8>, FrameError> {
    let mut wire = Vec::new();
    write_header(&mut wire, header).await?;
    Ok(wire)
}

async fn decode_with_byte(offset: usize, byte: u8) -> Result<RvFrameHeader, FrameError> {
    let mut wire = UDP_GRANT_WIRE.to_vec();
    wire[offset] = byte;
    read_header(&mut wire.as_slice()).await
}

fn assert_unexpected_eof<T: std::fmt::Debug>(result: &Result<T, FrameError>) {
    assert!(
        matches!(result, Err(FrameError::Io(err)) if err.kind() == ErrorKind::UnexpectedEof),
        "{result:?}"
    );
}

#[tokio::test]
async fn test_roundtrip_single_hop_tcp_without_grant() {
    let mut header = tcp_header();
    header.remaining_hops.push(hop(1, 1));
    let (mut writer, mut reader) = duplex(1);
    let expected = &header;
    let (encoded, decoded) = tokio::join!(
        async move { write_header(&mut writer, expected).await },
        async move { read_header(&mut reader).await }
    );
    encoded.unwrap();
    assert_eq!(decoded.unwrap(), header);
}

#[tokio::test]
async fn test_roundtrip_three_hops_with_via_endpoint() {
    const FIXTURE_SCHEME_OFFSET: usize = 23 + 16;

    let mut header = tcp_header();
    header.flags = FLAG_REVERSE_DIR;
    header.remaining_hops = vec![hop(1, 2), hop(2, 3), hop(3, 0xff)];
    header.remaining_hops[1].via_endpoint = Some("[2001:db8::1]:8443".into());
    let mut wire = encode(&header).await.unwrap();
    wire.extend_from_slice(b"first payload");
    let mut input = wire.as_slice();
    assert_eq!(read_header(&mut input).await.unwrap(), header);
    assert_eq!(input, b"first payload");

    // The wire limit is independent of the Community rule limit.
    header.remaining_hops.resize(MAX_REMAINING_HOPS, hop(4, 4));
    header.remaining_hops[0].endpoint = "e".repeat(MAX_TARGET_LEN);
    header.remaining_hops[0].via_endpoint = Some("v".repeat(MAX_TARGET_LEN));
    header.target = "é".repeat(MAX_TARGET_LEN / 2);
    let wire = encode(&header).await.unwrap();
    assert_eq!(read_header(&mut wire.as_slice()).await.unwrap(), header);

    for code in [0x01, 0x04, 0x10, 0xff] {
        header.remaining_hops.last_mut().unwrap().scheme_code = code;
        let wire = encode(&header).await.unwrap();
        assert_eq!(read_header(&mut wire.as_slice()).await.unwrap(), header);
    }

    for code in std::iter::once(0x00).chain(0x05..=0x0f) {
        header.remaining_hops.last_mut().unwrap().scheme_code = code;
        let mut output = Vec::new();
        let encoded = write_header(&mut output, &header).await;

        let mut wire = UDP_GRANT_WIRE.to_vec();
        wire[FIXTURE_SCHEME_OFFSET] = code;
        let mut input = wire.as_slice();
        let decoded = read_header(&mut input).await;

        assert!(
            matches!(&encoded, Err(FrameError::InvalidSchemeCode(n)) if *n == code)
                && matches!(&decoded, Err(FrameError::InvalidSchemeCode(n)) if *n == code),
            "scheme {code:#04x}: encode {encoded:?}, decode {decoded:?}"
        );
        assert_eq!(output.as_slice(), b"");
        assert_eq!(input, &wire[FIXTURE_SCHEME_OFFSET + 1..]);
    }
}

#[tokio::test]
async fn test_roundtrip_udp_with_grant_proof_and_flags() {
    let header = RvFrameHeader {
        flags: 0x05,
        hop_ttl: 8,
        rule_id: Uuid::nil(),
        cmd: FrameCmd::UdpStream,
        remaining_hops: vec![NextHopSpec {
            next_node_id: Uuid::from_bytes([0x11; 16]),
            scheme_code: 0x01,
            endpoint: "a:1".into(),
            via_endpoint: Some("c:3".into()),
        }],
        target: "b:2".into(),
        grant: Some(GrantAuth {
            grant_id: Uuid::from_bytes([0x22; 16]),
            proof: vec![0xde, 0xad],
        }),
    };
    assert_eq!(encode(&header).await.unwrap(), UDP_GRANT_WIRE);
    let mut input = UDP_GRANT_WIRE;
    assert_eq!(read_header(&mut input).await.unwrap(), header);
    assert_eq!(input, b"");

    for end in 0..UDP_GRANT_WIRE.len() {
        assert_unexpected_eof(&read_header(&mut &UDP_GRANT_WIRE[..end]).await);
    }
}

#[tokio::test]
async fn test_roundtrip_diag_empty_target() {
    let mut header = tcp_header();
    header.target.clear();
    for cmd in [FrameCmd::DiagEcho, FrameCmd::DiagThroughput] {
        header.cmd = cmd;
        let mut wire = encode(&header).await.unwrap();
        assert_eq!(read_header(&mut wire.as_slice()).await.unwrap(), header);

        for cmd in [FrameCmd::TcpConnect, FrameCmd::UdpStream] {
            header.cmd = cmd;
            wire[21] = cmd as u8;
            assert!(matches!(
                encode(&header).await,
                Err(FrameError::InvalidAddrLen(0))
            ));
            assert!(matches!(
                read_header(&mut wire.as_slice()).await,
                Err(FrameError::InvalidAddrLen(0))
            ));
        }
    }
}

#[tokio::test]
async fn test_reject_bad_magic_and_version() {
    assert!(matches!(
        decode_with_byte(0, 0).await,
        Err(FrameError::InvalidMagic([0, b'V']))
    ));
    assert!(matches!(
        decode_with_byte(2, 2).await,
        Err(FrameError::UnsupportedVersion(2))
    ));
    assert!(matches!(
        decode_with_byte(21, 0xfe).await,
        Err(FrameError::UnknownCommand(0xfe))
    ));
}

#[tokio::test]
async fn test_reject_reserved_flags_and_too_many_hops() {
    let mut header = tcp_header();
    for bit in 3..8 {
        header.flags = 1 << bit;
        assert!(
            matches!(encode(&header).await, Err(FrameError::InvalidFlags(flags)) if flags == header.flags)
        );
        assert!(
            matches!(decode_with_byte(3, header.flags).await, Err(FrameError::InvalidFlags(flags)) if flags == header.flags)
        );
    }
    header.flags = 0;
    header.remaining_hops = vec![hop(1, 1); 8];
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::TooManyHops(8))
    ));
    assert!(matches!(
        decode_with_byte(22, 8).await,
        Err(FrameError::TooManyHops(8))
    ));
}

#[tokio::test]
async fn test_reject_zero_hop_ttl() {
    let mut header = tcp_header();
    header.hop_ttl = 0;
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::HopTtlExhausted)
    ));
    assert!(matches!(
        decode_with_byte(4, 0).await,
        Err(FrameError::HopTtlExhausted)
    ));
}

#[tokio::test]
async fn test_reject_oversized_target_proof_and_invalid_utf8() {
    let mut header = tcp_header();
    header.target = "a".repeat(513);
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::InvalidAddrLen(513))
    ));

    for offset in [40, 45, 50] {
        let mut wire = UDP_GRANT_WIRE[..offset].to_vec();
        wire.extend_from_slice(&[2, 1]);
        assert!(matches!(
            read_header(&mut wire.as_slice()).await,
            Err(FrameError::InvalidAddrLen(513))
        ));
        assert!(matches!(
            decode_with_byte(offset + 2, 0xff).await,
            Err(FrameError::InvalidAddrUtf8)
        ));
    }

    header.target = "b:2".into();
    header.remaining_hops = vec![hop(1, 1)];
    header.remaining_hops[0].endpoint.clear();
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::InvalidAddrLen(0))
    ));
    assert!(matches!(
        decode_with_byte(41, 0).await,
        Err(FrameError::InvalidAddrLen(0))
    ));
    header.remaining_hops[0].endpoint = "e".repeat(513);
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::InvalidAddrLen(513))
    ));
    header.remaining_hops[0].endpoint = "a:1".into();
    header.remaining_hops[0].via_endpoint = Some("v".repeat(513));
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::InvalidAddrLen(513))
    ));
    header.remaining_hops[0].via_endpoint = None;

    header.flags = FLAG_HAS_GRANT;
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::GrantFlagMismatch)
    ));
    header.grant = Some(GrantAuth {
        grant_id: Uuid::nil(),
        proof: vec![0x5a; MAX_GRANT_PROOF_LEN],
    });
    let wire = encode(&header).await.unwrap();
    assert_eq!(read_header(&mut wire.as_slice()).await.unwrap(), header);
    header.flags = 0;
    assert!(matches!(
        encode(&header).await,
        Err(FrameError::GrantFlagMismatch)
    ));
    header.flags = FLAG_HAS_GRANT;
    for len in [0_u16, 257] {
        header
            .grant
            .as_mut()
            .unwrap()
            .proof
            .resize(usize::from(len), 0);
        assert!(
            matches!(encode(&header).await, Err(FrameError::InvalidGrantProofLen(n)) if n == usize::from(len))
        );
        let mut wire = UDP_GRANT_WIRE[..71].to_vec();
        wire.extend_from_slice(&len.to_be_bytes());
        assert!(
            matches!(read_header(&mut wire.as_slice()).await, Err(FrameError::InvalidGrantProofLen(n)) if n == usize::from(len))
        );
    }
}

#[tokio::test]
async fn test_udp_dgram_roundtrip_clean_eof_and_truncated_eof() {
    let mut wire = Vec::new();
    let max_payload = vec![0xa5; MAX_UDP_DGRAM_LEN];
    write_udp_dgram(&mut wire, b"abc").await.unwrap();
    assert_eq!(wire, b"\x00\x03abc");
    write_udp_dgram(&mut wire, &[]).await.unwrap();
    assert_eq!(&wire[5..], b"\x00\x00");
    write_udp_dgram(&mut wire, &max_payload).await.unwrap();
    assert_eq!(&wire[7..9], b"\xff\xe3");

    let mut buf = vec![0xff; 10];
    let mut input = wire.as_slice();
    assert_eq!(read_udp_dgram(&mut input, &mut buf).await.unwrap(), Some(3));
    assert_eq!(buf, b"abc");
    assert_eq!(read_udp_dgram(&mut input, &mut buf).await.unwrap(), Some(0));
    assert_eq!(buf.as_slice(), b"");
    assert_eq!(
        read_udp_dgram(&mut input, &mut buf).await.unwrap(),
        Some(65_507)
    );
    assert_eq!(buf, max_payload);
    assert_eq!(read_udp_dgram(&mut input, &mut buf).await.unwrap(), None);

    assert_unexpected_eof(&read_udp_dgram(&mut &b"\x00"[..], &mut buf).await);
    assert_unexpected_eof(&read_udp_dgram(&mut &b"\x00\x03ab"[..], &mut buf).await);
    assert!(matches!(
        read_udp_dgram(&mut &b"\xff\xe4"[..], &mut buf).await,
        Err(FrameError::DatagramTooLarge(65_508))
    ));
    let mut sink = Vec::new();
    assert!(matches!(
        write_udp_dgram(&mut sink, &vec![0; 65_508]).await,
        Err(FrameError::DatagramTooLarge(65_508))
    ));
    assert_eq!(sink.as_slice(), b"");

    let (mut writer, mut reader) = duplex(1);
    let datagram = &mut buf;
    let (sent, received) = tokio::join!(
        async move { writer.write_all(b"\x00\x01Z").await },
        async move { read_udp_dgram(&mut reader, datagram).await }
    );
    sent.unwrap();
    assert_eq!(received.unwrap(), Some(1));
    assert_eq!(buf, b"Z");
}

struct CountingWriter {
    wire: Vec<u8>,
    writes: usize,
}

impl AsyncWrite for CountingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.writes += 1;
        this.wire.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn test_write_udp_dgram_single_write() {
    let mut writer = CountingWriter {
        wire: Vec::new(),
        writes: 0,
    };
    write_udp_dgram(&mut writer, b"abc").await.unwrap();
    assert_eq!(writer.writes, 1);
    assert_eq!(writer.wire, b"\x00\x03abc");
    write_udp_dgram(&mut writer, b"").await.unwrap();
    assert_eq!(writer.writes, 2);
    assert_eq!(&writer.wire[5..], b"\x00\x00");
}
