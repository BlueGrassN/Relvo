use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use ipnet::IpNet;
use relvo_transport::proxy_proto::{
    ProxyProtoError, ProxyProtoMode, encode_ppv1, encode_ppv2, is_trusted_proxy,
    read_inbound_proxy_proto, unwrap_udp_ppv2, unwrap_udp_ppv2_endpoints, wrap_udp_ppv2,
};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};

const MAGIC: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const WAIT: Duration = Duration::from_secs(1);

fn trusted() -> [IpNet; 2] {
    ["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()]
}

fn peer() -> SocketAddr {
    "127.0.0.1:12345".parse().unwrap()
}

fn binary(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = MAGIC.to_vec();
    packet.extend_from_slice(&[command, family]);
    packet.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

#[tokio::test]
async fn test_ppv1_ipv4_ipv6_unknown_and_leftover() {
    let payload = b"\x16\x03\x01\x00\x05";
    for (header, expected, destination) in [
        (
            &b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n"[..],
            Some("192.0.2.1:1234"),
            "198.51.100.2:443",
        ),
        (
            &b"PROXY TCP6 2001:db8::1 2001:db8::2 0 65535\r\n"[..],
            Some("[2001:db8::1]:0"),
            "[2001:db8::2]:65535",
        ),
        (&b"PROXY UNKNOWN\r\n"[..], None, ""),
        (&b"PROXY UNKNOWN ignored fields\r\n"[..], None, ""),
    ] {
        let expected = expected.map(|addr| addr.parse().unwrap());
        if let Some(source) = expected {
            assert_eq!(
                encode_ppv1(source, destination.parse().unwrap())
                    .unwrap()
                    .as_ref(),
                header
            );
        }
        let wire = [header, payload].concat();
        let mut stream = wire.as_slice();
        let result = read_inbound_proxy_proto(
            &mut stream,
            peer(),
            ProxyProtoMode::V1Only,
            &trusted(),
            WAIT,
        )
        .await
        .unwrap();
        assert_eq!(result.client_addr, expected);
        assert_eq!(result.leftover.as_ref(), payload);
        assert_eq!(stream, []);
    }
}

#[tokio::test]
async fn test_ppv2_roundtrip_with_tlv_and_leftover() {
    let http = b"GET / HTTP/1.1\r\n\r\n";
    for (source, destination, family, address_len) in [
        ("192.0.2.1:4660", "198.51.100.2:443", 0x11, 12),
        ("[2001:db8::1]:4660", "[2001:db8::2]:443", 0x21, 36),
    ] {
        let source = source.parse().unwrap();
        let header = encode_ppv2(source, destination.parse().unwrap()).unwrap();
        assert_eq!(&header[..12], MAGIC);
        assert_eq!(&header[12..16], &[0x21, family, 0, address_len]);
        assert_eq!(&header[header.len() - 4..], &[0x12, 0x34, 0x01, 0xbb]);
        let body = [&header[16..], &[0xe0, 0, 2, 0xab, 0xcd]].concat();
        let wire = [binary(0x21, family, &body).as_slice(), http].concat();
        let result = read_inbound_proxy_proto(
            &mut wire.as_slice(),
            peer(),
            ProxyProtoMode::AutoAccept,
            &trusted(),
            WAIT,
        )
        .await
        .unwrap();
        assert_eq!(result.client_addr, Some(source));
        assert_eq!(result.leftover.as_ref(), http);
    }
}

#[tokio::test]
async fn test_untrusted_peer_rejected_and_v4_mapped_trusted() {
    let header = b"PROXY TCP4 127.0.0.1 127.0.0.2 1234 443\r\n";
    let outsider: SocketAddr = "192.0.2.1:12345".parse().unwrap();
    let error = ProxyProtoError::UntrustedPeer(outsider.ip());
    assert!(!format!("{error} {error:?}").contains("192.0.2.1"));
    for mode in [
        ProxyProtoMode::AutoAccept,
        ProxyProtoMode::V1Only,
        ProxyProtoMode::V2Only,
    ] {
        let mut reader = header.as_slice();
        assert!(matches!(
            read_inbound_proxy_proto(&mut reader, outsider, mode, &trusted(), Duration::ZERO).await,
            Err(ProxyProtoError::UntrustedPeer(ip)) if ip == outsider.ip()
        ));
        assert_eq!(reader, header);
    }
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:12345".parse().unwrap();
    assert!(is_trusted_proxy(mapped.ip(), &trusted()));
    assert!(is_trusted_proxy("::1".parse().unwrap(), &trusted()));
    assert!(!is_trusted_proxy(
        "::127.0.0.1".parse().unwrap(),
        &trusted()
    ));
    assert!(!is_trusted_proxy(peer().ip(), &[]));
    let result = read_inbound_proxy_proto(
        &mut header.as_slice(),
        mapped,
        ProxyProtoMode::AutoAccept,
        &trusted(),
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!(result.client_addr, Some("127.0.0.1:1234".parse().unwrap()));
}

#[tokio::test]
async fn test_malformed_and_oversized_pp_rejected() {
    let mut oversized_v1 = b"PROXY UNKNOWN ".to_vec();
    oversized_v1.resize(200, b'x');
    let mut bad_magic = binary(0x21, 0x11, &[0; 12]);
    bad_magic[4] = 0xff;
    let oversized_v2 = binary(0x21, 0x11, &[0; 4097]);
    for (mode, mut wire) in [
        (ProxyProtoMode::V1Only, oversized_v1.as_slice()),
        (ProxyProtoMode::V2Only, bad_magic.as_slice()),
        (ProxyProtoMode::V2Only, &oversized_v2[..16]),
        (ProxyProtoMode::AutoAccept, &b"plain payload"[..]),
        (ProxyProtoMode::V1Only, &b"PROXY UNKNOWN\n"[..]),
        (ProxyProtoMode::V1Only, &b"PROXY  UNKNOWN\r\n"[..]),
        (
            ProxyProtoMode::V1Only,
            &b"PROXY TCP4 192.0.2.1 ::1 1 2\r\n"[..],
        ),
        (
            ProxyProtoMode::V1Only,
            &b"PROXY TCP4 192.0.2.1 192.0.2.2 +1 2\r\n"[..],
        ),
        (
            ProxyProtoMode::V1Only,
            &b"PROXY TCP4 192.0.2.1 192.0.2.2 1 02\r\n"[..],
        ),
        (
            ProxyProtoMode::V1Only,
            &b"PROXY TCP4 192.0.2.1 192.0.2.2 1 65536\r\n"[..],
        ),
        (
            ProxyProtoMode::V1Only,
            &b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2 extra\r\n"[..],
        ),
    ] {
        assert!(
            read_inbound_proxy_proto(&mut wire, peer(), mode, &trusted(), WAIT)
                .await
                .is_err(),
            "accepted invalid header {wire:?}"
        );
    }
    for (source, destination, family, address_len) in [
        ("192.0.2.1:5", "192.0.2.2:6", 0x12, 12),
        ("[2001:db8::1]:5", "[2001:db8::2]:6", 0x22, 36),
    ] {
        let source = source.parse().unwrap();
        let destination = destination.parse().unwrap();
        let packet = wrap_udp_ppv2(source, destination, b"\x00udp").unwrap();
        assert_eq!(&packet[..12], MAGIC);
        assert_eq!(&packet[12..16], &[0x21, family, 0, address_len]);
        let result = unwrap_udp_ppv2(&packet, peer(), &trusted()).unwrap();
        assert_eq!(result, (Some(source), b"\x00udp".as_slice()));
        assert!(unwrap_udp_ppv2(&packet, peer(), &[]).is_err());
        assert!(unwrap_udp_ppv2(&packet[..16], peer(), &trusted()).is_err());
    }
}

#[tokio::test]
async fn test_modes_and_partial_read_timeout() {
    let mut stream = b"PROXY UNKNOWN\r\npayload".as_slice();
    let result = read_inbound_proxy_proto(
        &mut stream,
        peer(),
        ProxyProtoMode::Off,
        &[],
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert!(result.client_addr.is_none() && result.leftover.is_empty());
    assert_eq!(stream, b"PROXY UNKNOWN\r\npayload");
    assert!(
        read_inbound_proxy_proto(
            &mut stream,
            peer(),
            ProxyProtoMode::V2Only,
            &trusted(),
            WAIT
        )
        .await
        .is_err()
    );

    let (mut writer, mut reader) = io::duplex(16);
    writer.write_all(b"PROXY UN").await.unwrap();
    assert!(matches!(
        read_inbound_proxy_proto(
            &mut reader,
            peer(),
            ProxyProtoMode::AutoAccept,
            &trusted(),
            Duration::from_millis(20)
        )
        .await,
        Err(ProxyProtoError::Timeout)
    ));
    drop(writer);
    let mut short = b"PROXY UNKNOWN\r".as_slice();
    assert!(matches!(
        read_inbound_proxy_proto(&mut short, peer(), ProxyProtoMode::AutoAccept, &trusted(), WAIT).await,
        Err(ProxyProtoError::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
    ));
}

#[tokio::test]
async fn test_fragmentation_and_pipeline_beyond_read_buffer() {
    let header = encode_ppv2(
        "192.0.2.1:1234".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
    )
    .unwrap();
    let payload = vec![0x5a; 9000];
    let wire = [header.as_ref(), &payload].concat();
    let mut stream = wire.as_slice();
    let result = read_inbound_proxy_proto(
        &mut stream,
        peer(),
        ProxyProtoMode::V2Only,
        &trusted(),
        WAIT,
    )
    .await
    .unwrap();
    assert!(!result.leftover.is_empty() && !stream.is_empty());
    assert_eq!([result.leftover.as_ref(), stream].concat(), payload);

    let (mut writer, mut reader) = io::duplex(1);
    let send = async {
        for byte in header {
            writer.write_u8(byte).await.unwrap();
        }
        writer.write_all(b"tail").await.unwrap();
    };
    let receive = async {
        let result = read_inbound_proxy_proto(
            &mut reader,
            peer(),
            ProxyProtoMode::AutoAccept,
            &trusted(),
            WAIT,
        )
        .await
        .unwrap();
        assert_eq!(result.client_addr, Some("192.0.2.1:1234".parse().unwrap()));
        let mut tail = result.leftover.to_vec();
        while tail.len() < 4 {
            tail.push(reader.read_u8().await.unwrap());
        }
        assert_eq!(tail, b"tail");
    };
    tokio::join!(send, receive);
}

#[tokio::test]
async fn test_v2_local_unspec_reserved_and_tlv_bounds() {
    for (command, family, body) in [
        (0x20, 0xff, &[1, 2, 3][..]),
        (0x21, 0x00, &[][..]),
        (0x21, 0x31, &[0; 216][..]),
    ] {
        let mut wire = binary(command, family, body);
        wire.extend_from_slice(b"tail");
        let mut stream = wire.as_slice();
        let result = read_inbound_proxy_proto(
            &mut stream,
            peer(),
            ProxyProtoMode::V2Only,
            &trusted(),
            WAIT,
        )
        .await
        .unwrap();
        assert_eq!(result.client_addr, None);
        assert_eq!([result.leftover.as_ref(), stream].concat(), b"tail");
    }
    for (command, family, body) in [
        (0x31, 0x11, &[0; 12][..]),
        (0x22, 0x11, &[0; 12][..]),
        (0x21, 0x10, &[0; 12][..]),
        (0x21, 0x01, &[][..]),
        (0x21, 0x13, &[0; 12][..]),
        (0x21, 0x41, &[0; 12][..]),
        (0x21, 0x21, &[0; 35][..]),
        (0x21, 0x11, &[0; 13][..]),
        (
            0x21,
            0x11,
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1][..],
        ),
    ] {
        let wire = binary(command, family, body);
        assert!(
            read_inbound_proxy_proto(
                &mut wire.as_slice(),
                peer(),
                ProxyProtoMode::V2Only,
                &trusted(),
                WAIT
            )
            .await
            .is_err()
        );
    }
    let mut body = vec![0; 12];
    body.extend_from_slice(&[0x04, 0x0f, 0xf1]);
    body.resize(4096, 0);
    let wire = binary(0x21, 0x11, &body);
    let result = read_inbound_proxy_proto(
        &mut wire.as_slice(),
        peer(),
        ProxyProtoMode::V2Only,
        &trusted(),
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!(result.client_addr, Some("0.0.0.0:0".parse().unwrap()));
}

#[tokio::test]
async fn test_exact_header_limits_and_mixed_family_encoding() {
    let mut v1 = b"PROXY UNKNOWN ".to_vec();
    // HAProxy PPv1 maximum is 107 bytes including CRLF.
    v1.resize(105, b'x');
    v1.extend_from_slice(b"\r\n");
    let result = read_inbound_proxy_proto(
        &mut v1.as_slice(),
        peer(),
        ProxyProtoMode::V1Only,
        &trusted(),
        WAIT,
    )
    .await
    .unwrap();
    assert!(result.client_addr.is_none());
    v1.insert(105, b'x');
    assert!(matches!(
        read_inbound_proxy_proto(
            &mut v1.as_slice(),
            peer(),
            ProxyProtoMode::V1Only,
            &trusted(),
            WAIT
        )
        .await,
        Err(ProxyProtoError::HeaderTooLong)
    ));

    let wire = binary(0x21, 0x11, &[0; 4097]);
    let mut stream = wire.as_slice();
    assert!(matches!(
        read_inbound_proxy_proto(
            &mut stream,
            peer(),
            ProxyProtoMode::V2Only,
            &trusted(),
            WAIT
        )
        .await,
        Err(ProxyProtoError::HeaderTooLong)
    ));
    assert_eq!(stream, &wire[16..]);

    let ipv6 = "[::1]:443".parse().unwrap();
    assert!(matches!(
        encode_ppv1(peer(), ipv6),
        Err(ProxyProtoError::AddressFamilyMismatch)
    ));
    assert!(matches!(
        encode_ppv2(peer(), ipv6),
        Err(ProxyProtoError::AddressFamilyMismatch)
    ));
    assert!(matches!(
        wrap_udp_ppv2(peer(), ipv6, b""),
        Err(ProxyProtoError::AddressFamilyMismatch)
    ));
}

#[tokio::test]
async fn test_ppv2_ip_transport_mismatch_rejected_unix_fallback() {
    for (stream_family, dgram_family, width) in
        [(0x11, 0x12, 12), (0x21, 0x22, 36), (0x31, 0x32, 216)]
    {
        let mut body = vec![0; width];
        body.extend_from_slice(&[0x04, 0, 1, 0]);
        let mut dgram = binary(0x21, dgram_family, &body);
        dgram.extend_from_slice(b"tail");
        let mut stream = binary(0x21, stream_family, &body);
        stream.extend_from_slice(b"tail");
        if width == 216 {
            // UNIX endpoints carry no IP, so a mismatch still falls back
            // to the peer address instead of exposing a claimed source.
            let result = read_inbound_proxy_proto(
                &mut dgram.as_slice(),
                peer(),
                ProxyProtoMode::V2Only,
                &trusted(),
                WAIT,
            )
            .await
            .unwrap();
            assert_eq!(result.client_addr, None);
            assert_eq!(result.leftover.as_ref(), b"tail");
            assert_eq!(
                unwrap_udp_ppv2(&stream, peer(), &trusted()).unwrap(),
                (None, b"tail".as_slice())
            );
        } else {
            assert!(matches!(
                read_inbound_proxy_proto(
                    &mut dgram.as_slice(),
                    peer(),
                    ProxyProtoMode::V2Only,
                    &trusted(),
                    WAIT,
                )
                .await,
                Err(ProxyProtoError::InvalidHeader)
            ));
            assert!(matches!(
                unwrap_udp_ppv2(&stream, peer(), &trusted()),
                Err(ProxyProtoError::InvalidHeader)
            ));
        }

        for bad_body in [&body[..width - 1], &body[..width + 3]] {
            let dgram = binary(0x21, dgram_family, bad_body);
            assert!(matches!(
                read_inbound_proxy_proto(
                    &mut dgram.as_slice(),
                    peer(),
                    ProxyProtoMode::V2Only,
                    &trusted(),
                    WAIT,
                )
                .await,
                Err(ProxyProtoError::InvalidHeader)
            ));
            let stream = binary(0x21, stream_family, bad_body);
            assert!(matches!(
                unwrap_udp_ppv2(&stream, peer(), &trusted()),
                Err(ProxyProtoError::InvalidHeader)
            ));
        }
    }
}

#[test]
fn test_ppv2_udp_wire_budget() {
    const LIMIT: usize = 65_507;
    for (src, dst, header_len) in [
        ("192.0.2.1:5", "192.0.2.2:6", 28),
        ("[2001:db8::1]:5", "[2001:db8::2]:6", 52),
    ] {
        let src = src.parse().unwrap();
        let dst = dst.parse().unwrap();
        let mut payload = vec![0xdb; LIMIT - header_len];
        let packet = wrap_udp_ppv2(src, dst, &payload).unwrap();
        assert_eq!(packet.len(), LIMIT);
        assert_eq!(
            unwrap_udp_ppv2(&packet, peer(), &trusted()).unwrap(),
            (Some(src), payload.as_slice())
        );

        payload.push(0xdb);
        let mut oversized_packet = packet.to_vec();
        oversized_packet.push(0xdb);
        let outbound = wrap_udp_ppv2(src, dst, &payload);
        let inbound = unwrap_udp_ppv2(&oversized_packet, peer(), &trusted());
        assert!(
            outbound.is_err() && inbound.is_err(),
            "one byte over budget: outbound accepted = {}, inbound accepted = {}",
            outbound.is_ok(),
            inbound.is_ok()
        );
    }
}

#[test]
fn test_udp_ppv2_decodes_claimed_endpoint_pairs() {
    let ipv4 = [192, 0, 2, 1, 198, 51, 100, 2];
    let ipv6 = [
        [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [
            0x20, 1, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ],
    ]
    .concat();
    let ports = [0x12, 0x34, 0x01, 0xbb];
    let tlv = [0xe0, 0, 1, 0xff];
    let payload = b"\x00udp".as_slice();
    for (family, ips, src, dst, sender) in [
        (
            0x12,
            ipv4.as_slice(),
            "192.0.2.1:4660",
            "198.51.100.2:443",
            "[::1]:12345",
        ),
        (
            0x22,
            ipv6.as_slice(),
            "[2001:db8::1]:4660",
            "[2001:db8:abcd::2]:443",
            "127.0.0.1:12345",
        ),
    ] {
        let mut packet = binary(0x21, family, &[ips, &ports, &tlv].concat());
        packet.extend_from_slice(payload);
        let sender = sender.parse().unwrap();
        let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
        let (endpoints, tail) = unwrap_udp_ppv2_endpoints(&packet, sender, &trusted()).unwrap();
        assert_eq!(endpoints, Some((src, dst)));
        assert_eq!(tail, payload);
        assert_eq!(
            unwrap_udp_ppv2(&packet, sender, &trusted()).unwrap(),
            (Some(src), payload)
        );

        let (src, dst) = endpoints.unwrap();
        let reencoded = wrap_udp_ppv2(src, dst, tail).unwrap();
        let mut expected = binary(0x21, family, &[ips, &ports].concat());
        expected.extend_from_slice(payload);
        assert_eq!(reencoded.as_ref(), expected.as_slice());
    }
}

#[test]
fn test_udp_ppv2_endpoint_pair_fallback_and_validation() {
    let payload = b"tail".as_slice();
    for (command, family, body) in [
        (0x20, 0xff, &[1, 2, 3][..]),
        (0x21, 0x00, &[][..]),
        (0x21, 0x32, &[0; 216][..]),
    ] {
        let mut packet = binary(command, family, body);
        packet.extend_from_slice(payload);
        assert_eq!(
            unwrap_udp_ppv2_endpoints(&packet, peer(), &trusted()).unwrap(),
            (None, payload)
        );
        assert_eq!(
            unwrap_udp_ppv2(&packet, peer(), &trusted()).unwrap(),
            (None, payload)
        );
    }

    // STREAM IP headers on a UDP datagram (and vice versa below) are a
    // protocol mismatch, not a silent fallback to the proxy address.
    for (family, width) in [(0x11, 12), (0x21, 36)] {
        let mut packet = binary(0x21, family, &vec![0; width]);
        packet.extend_from_slice(payload);
        assert!(matches!(
            unwrap_udp_ppv2_endpoints(&packet, peer(), &trusted()),
            Err(ProxyProtoError::InvalidHeader)
        ));
        assert!(matches!(
            unwrap_udp_ppv2(&packet, peer(), &trusted()),
            Err(ProxyProtoError::InvalidHeader)
        ));
    }

    let malformed_tlv = binary(0x21, 0x12, &[0; 13]);
    let truncated = binary(0x21, 0x22, &[0; 36]);
    for packet in [malformed_tlv.as_slice(), &truncated[..truncated.len() - 1]] {
        assert!(matches!(
            unwrap_udp_ppv2_endpoints(packet, peer(), &trusted()),
            Err(ProxyProtoError::InvalidHeader)
        ));
        assert!(matches!(
            unwrap_udp_ppv2(packet, peer(), &trusted()),
            Err(ProxyProtoError::InvalidHeader)
        ));
    }
    assert!(matches!(
        unwrap_udp_ppv2_endpoints(&malformed_tlv, peer(), &[]),
        Err(ProxyProtoError::UntrustedPeer(ip)) if ip == peer().ip()
    ));
}

#[test]
fn trust_tracks_the_physical_address_family_and_exact_prefix() {
    let peers = [
        "192.0.2.1",
        "::ffff:192.0.2.1",
        "192.0.2.2",
        "::ffff:192.0.2.2",
        "2001:db8::1",
        "2001:db8::2",
    ];
    for (network, allowed) in [
        ("192.0.2.1/32", [true, true, false, false, false, false]),
        (
            "::ffff:192.0.2.1/128",
            [true, true, false, false, false, false],
        ),
        ("192.0.2.0/24", [true, true, true, true, false, false]),
        (
            "::ffff:192.0.2.0/120",
            [true, true, true, true, false, false],
        ),
        ("::ffff:0:0/96", [true, true, true, true, false, false]),
        ("0.0.0.0/0", [true, true, true, true, false, false]),
        ("::fffe:0:0/95", [false; 6]),
        ("::/0", [false, false, false, false, true, true]),
        ("2001:db8::1/128", [false, false, false, false, true, false]),
    ] {
        let trusted = [network.parse().unwrap()];
        for (peer, expected) in peers.into_iter().zip(allowed) {
            assert_eq!(
                is_trusted_proxy(peer.parse().unwrap(), &trusted),
                expected,
                "{network} on {peer}"
            );
        }
    }
}

#[tokio::test]
async fn test_trusted_mapped_cidr_and_canonical_decoded_source() {
    let mapped_net: IpNet = "::ffff:10.0.0.0/104".parse().unwrap();
    assert!(is_trusted_proxy("10.0.0.1".parse().unwrap(), &[mapped_net]));
    assert!(is_trusted_proxy(
        "::ffff:10.0.0.1".parse().unwrap(),
        &[mapped_net]
    ));
    assert!(is_trusted_proxy(
        "10.0.0.1".parse().unwrap(),
        &["::ffff:10.0.0.1/128".parse().unwrap()]
    ));
    assert!(!is_trusted_proxy(
        "11.0.0.1".parse().unwrap(),
        &[mapped_net]
    ));
    assert!(!is_trusted_proxy(
        "2001:db8::1".parse().unwrap(),
        &[mapped_net]
    ));
    assert!(!is_trusted_proxy(
        "192.0.2.1".parse().unwrap(),
        &["::/0".parse().unwrap()]
    ));

    // PPv1 TCP6 carrying IPv4-mapped addresses canonicalizes the source,
    // and a mapped trusted CIDR accepts the IPv4 peer.
    let header = b"PROXY TCP6 ::ffff:192.0.2.1 ::ffff:198.51.100.2 1234 443\r\npayload";
    let mut v1 = header.as_slice();
    let result = read_inbound_proxy_proto(
        &mut v1,
        peer(),
        ProxyProtoMode::V1Only,
        &["::ffff:127.0.0.0/104".parse().unwrap()],
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!(result.client_addr, Some("192.0.2.1:1234".parse().unwrap()));
    assert_eq!(result.leftover.as_ref(), b"payload");
    assert_eq!(v1, []);

    // PPv2 INET6 carrying IPv4-mapped endpoints canonicalizes both sides.
    let ports = [0x04, 0xd2, 0x01, 0xbb];
    let mut body = Vec::new();
    body.extend_from_slice(&Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets());
    body.extend_from_slice(&Ipv4Addr::new(198, 51, 100, 2).to_ipv6_mapped().octets());
    body.extend_from_slice(&ports);
    let expected_src: SocketAddr = "192.0.2.1:1234".parse().unwrap();
    let expected_dst: SocketAddr = "198.51.100.2:443".parse().unwrap();

    let mut dgram = binary(0x21, 0x22, &body);
    dgram.extend_from_slice(b"tail");
    let (endpoints, payload) = unwrap_udp_ppv2_endpoints(&dgram, peer(), &trusted()).unwrap();
    assert_eq!(endpoints, Some((expected_src, expected_dst)));
    assert_eq!(payload, b"tail");
    assert_eq!(
        unwrap_udp_ppv2(&dgram, peer(), &trusted()).unwrap(),
        (Some(expected_src), b"tail".as_slice())
    );

    let mut stream = binary(0x21, 0x21, &body);
    stream.extend_from_slice(b"tail");
    let mut stream_reader = stream.as_slice();
    let result = read_inbound_proxy_proto(
        &mut stream_reader,
        peer(),
        ProxyProtoMode::V2Only,
        &trusted(),
        WAIT,
    )
    .await
    .unwrap();
    assert_eq!(result.client_addr, Some(expected_src));
    assert_eq!(result.leftover.as_ref(), b"tail");
}
