use std::io::ErrorKind;
use std::pin::Pin;
use std::task::{Context, Poll};

use relvo_transport::frame::{
    DEFAULT_HOP_TTL, FLAG_HAS_GRANT, FLAG_PROXY_PROTO, FLAG_REVERSE_DIR, FrameCmd, FrameError,
    GrantAuth, MAX_GRANT_PROOF_LEN, MAX_TARGET_LEN, MAX_UDP_DGRAM_LEN, RvFrameHeader, read_header,
    read_udp_dgram, write_header, write_udp_dgram,
};
use tokio::io::{AsyncWrite, AsyncWriteExt, duplex};
use uuid::Uuid;

const UDP_GRANT_WIRE: &[u8] = b"\x52\x56\x02\x05\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x62\x3a\x32\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x00\x02\xde\xad";

fn tcp_header() -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        hop_ttl: DEFAULT_HOP_TTL,
        rule_id: Uuid::from_bytes([0x48; 16]),
        cmd: FrameCmd::TcpConnect,
        plan: None,
        target: "ExAmPlE.invalid:443".into(),
        grant: None,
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
    let header = tcp_header();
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
async fn reverse_request_uses_the_same_header_and_preserves_payload() {
    let frame = RvFrameHeader {
        flags: FLAG_REVERSE_DIR,
        target: "e".repeat(MAX_TARGET_LEN),
        ..tcp_header()
    };
    let mut bytes = encode(&frame).await.unwrap();
    bytes.extend_from_slice(b"first payload");
    let mut input = bytes.as_slice();
    assert_eq!(read_header(&mut input).await.unwrap(), frame);
    assert_eq!(input, b"first payload");
}

#[tokio::test]
async fn test_roundtrip_udp_with_grant_proof_and_flags() {
    let header = RvFrameHeader {
        flags: 0x05,
        hop_ttl: 8,
        rule_id: Uuid::nil(),
        cmd: FrameCmd::UdpStream,
        plan: None,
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
        decode_with_byte(2, 1).await,
        Err(FrameError::UnsupportedVersion(1))
    ));
    assert!(matches!(
        decode_with_byte(21, 0xfe).await,
        Err(FrameError::UnknownCommand(0xfe))
    ));
}

#[tokio::test]
async fn test_reject_reserved_flags() {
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

    let mut wire = UDP_GRANT_WIRE[..38].to_vec();
    wire.extend_from_slice(&[2, 1]);
    assert!(matches!(
        read_header(&mut wire.as_slice()).await,
        Err(FrameError::InvalidAddrLen(513))
    ));
    assert!(matches!(
        decode_with_byte(40, 0xff).await,
        Err(FrameError::InvalidAddrUtf8)
    ));
    header.target = "a".repeat(MAX_TARGET_LEN);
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
        let mut wire = UDP_GRANT_WIRE[..59].to_vec();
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

#[tokio::test]
async fn local_plan_has_constant_size_and_preserves_payload() {
    for cmd in [FrameCmd::TcpConnect, FrameCmd::UdpMux] {
        for hop_ttl in [1, 3, 4, 8, 9, u8::MAX] {
            let frame = RvFrameHeader {
                cmd,
                hop_ttl,
                plan: Some([7; 16]),
                ..tcp_header()
            };
            let mut bytes = encode(&frame).await.unwrap();
            assert_eq!(&bytes[..4], b"RV\x02\x00");
            assert_eq!(&bytes[22..38], &[7; 16]);
            assert_eq!(bytes.len(), 40 + frame.target.len());
            for end in 0..bytes.len() {
                assert_unexpected_eof(&read_header(&mut &bytes[..end]).await);
            }
            bytes.extend_from_slice(b"body");
            let mut input = bytes.as_slice();
            assert_eq!(read_header(&mut input).await.unwrap(), frame);
            assert_eq!(input, b"body");
        }
    }
}

#[tokio::test]
async fn local_plan_preserves_proxy_flag_and_first_application_byte() {
    for cmd in [FrameCmd::TcpConnect, FrameCmd::UdpMux] {
        let frame = RvFrameHeader {
            cmd,
            flags: FLAG_PROXY_PROTO,
            plan: Some([7; 16]),
            ..tcp_header()
        };
        let mut wire = encode(&frame).await.unwrap();
        assert_eq!(wire[3], FLAG_PROXY_PROTO);
        wire.extend_from_slice(b"body");
        let mut input = wire.as_slice();
        assert_eq!(read_header(&mut input).await.unwrap(), frame);
        assert_eq!(input, b"body");
    }
}

#[tokio::test]
async fn local_plan_rejects_flags_unsupported_commands_and_empty_identifiers() {
    let frame = RvFrameHeader {
        plan: Some([7; 16]),
        ..tcp_header()
    };
    let valid = encode(&frame).await.unwrap();
    for (offset, byte) in [
        (3, FLAG_REVERSE_DIR),
        (3, FLAG_HAS_GRANT),
        (3, FLAG_PROXY_PROTO | FLAG_REVERSE_DIR),
        (3, FLAG_PROXY_PROTO | FLAG_HAS_GRANT),
        (21, FrameCmd::UdpStream as u8),
        (21, FrameCmd::DiagEcho as u8),
    ] {
        let mut invalid = valid.clone();
        invalid[offset] = byte;
        assert!(matches!(
            read_header(&mut invalid.as_slice()).await,
            Err(FrameError::InvalidRouteStage)
        ));
    }
    let mut out = vec![];
    for bad in [
        RvFrameHeader {
            flags: FLAG_PROXY_PROTO | FLAG_REVERSE_DIR,
            ..frame.clone()
        },
        RvFrameHeader {
            plan: Some([0; 16]),
            ..frame.clone()
        },
        RvFrameHeader {
            flags: FLAG_HAS_GRANT,
            ..frame.clone()
        },
        RvFrameHeader {
            cmd: FrameCmd::DiagThroughput,
            ..frame
        },
    ] {
        assert!(matches!(
            write_header(&mut out, &bad).await,
            Err(FrameError::InvalidRouteStage)
        ));
    }
    assert_eq!(out, [] as [u8; 0]);
}

#[tokio::test]
async fn scoped_header_is_limited_to_the_first_tcp_edge() {
    let frame = RvFrameHeader {
        plan: Some([7; 16]),
        flags: FLAG_HAS_GRANT,
        hop_ttl: 2,
        grant: Some(GrantAuth {
            grant_id: Uuid::new_v4(),
            proof: vec![5; 32],
        }),
        ..tcp_header()
    };
    let wire = encode(&frame).await.unwrap();
    assert_eq!(read_header(&mut wire.as_slice()).await.unwrap(), frame);
    for (offset, byte) in [
        (3, FLAG_HAS_GRANT | FLAG_REVERSE_DIR),
        (4, 1),
        (4, 3),
        (21, FrameCmd::UdpMux as u8),
    ] {
        let mut bad = wire.clone();
        bad[offset] = byte;
        assert!(matches!(
            read_header(&mut bad.as_slice()).await,
            Err(FrameError::InvalidRouteStage)
        ));
    }
}
