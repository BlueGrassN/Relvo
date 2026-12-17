use std::{
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use relvo_core::peek::{
    BlockReason, PeekDecision, PeekPolicy, inspect_first_non_empty_client_chunk,
    inspect_tcp_first_packet, inspect_udp_first_packet, peek_pre_dial_tls,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};
use tokio::time::{sleep, timeout};

const BT: &[u8] = b"\x13BitTorrent protocol";
const ALLOW: PeekDecision = PeekDecision::Allow { sni: None };

// Captured from rustls 0.23.48 ClientConnection::write_tls for peek.example,
// with ClientConfig::enable_sni set to true and false, respectively.
const HELLO: &[u8] = &[
    0x16, 0x03, 0x01, 0x01, 0x2b, 0x01, 0x00, 0x01, 0x27, 0x03, 0x03, 0x52, 0xa8, 0x3e, 0x17, 0x9f,
    0x57, 0xcf, 0x96, 0x18, 0x82, 0x57, 0x22, 0x60, 0xd7, 0xe5, 0xd3, 0xfd, 0x73, 0xc1, 0x32, 0xa8,
    0xb3, 0x65, 0x01, 0xa9, 0x85, 0xa6, 0x48, 0x4e, 0x3a, 0xa8, 0x11, 0x20, 0xee, 0x83, 0x80, 0xa0,
    0x0f, 0x7d, 0xd9, 0xb6, 0x0e, 0xab, 0x3b, 0x47, 0xa1, 0x22, 0xab, 0x85, 0x5d, 0x42, 0x41, 0x7c,
    0x06, 0x63, 0x03, 0xef, 0x9a, 0x22, 0x3f, 0x8b, 0xf0, 0xf5, 0x29, 0x67, 0x00, 0x14, 0x13, 0x02,
    0x13, 0x01, 0x13, 0x03, 0xc0, 0x2c, 0xc0, 0x2b, 0xcc, 0xa9, 0xc0, 0x30, 0xc0, 0x2f, 0xcc, 0xa8,
    0x00, 0xff, 0x01, 0x00, 0x00, 0xca, 0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x05, 0x03, 0x04, 0x03,
    0x08, 0x07, 0x08, 0x06, 0x08, 0x05, 0x08, 0x04, 0x06, 0x01, 0x05, 0x01, 0x04, 0x01, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x11, 0x00, 0x0f, 0x00, 0x00,
    0x0c, 0x70, 0x65, 0x65, 0x6b, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x00, 0x0a, 0x00,
    0x08, 0x00, 0x06, 0x00, 0x18, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x17, 0x00, 0x00, 0x00, 0x05, 0x00,
    0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x33, 0x00, 0x67,
    0x00, 0x65, 0x00, 0x18, 0x00, 0x61, 0x04, 0x00, 0x87, 0x07, 0xa8, 0x17, 0x67, 0x4e, 0x6f, 0x95,
    0x4f, 0x54, 0xe9, 0xe2, 0x8c, 0x5f, 0x9f, 0x8e, 0xb6, 0x2f, 0x88, 0x4f, 0xd9, 0x4c, 0x61, 0x63,
    0x7b, 0x82, 0xdc, 0x7b, 0xaf, 0x3a, 0x17, 0x34, 0x7c, 0xde, 0x03, 0x5b, 0x45, 0x8c, 0xa4, 0xcf,
    0x0f, 0xa7, 0x34, 0x10, 0x33, 0x89, 0x24, 0xc0, 0x22, 0xe4, 0x63, 0xc8, 0x04, 0xed, 0x75, 0x17,
    0x92, 0x55, 0x72, 0x62, 0x5c, 0x1b, 0xe4, 0xfe, 0xb0, 0xdb, 0x56, 0x26, 0x43, 0xcf, 0x7b, 0xa0,
    0x6c, 0x54, 0xcd, 0x4e, 0xdc, 0xa4, 0x24, 0xf5, 0x24, 0x0c, 0xba, 0xcd, 0xcb, 0x43, 0x10, 0xd3,
    0xfa, 0x4b, 0xa3, 0x5e, 0xd4, 0x47, 0xb9, 0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
];
const HELLO_WITHOUT_SNI: &[u8] = &[
    0x16, 0x03, 0x01, 0x01, 0x16, 0x01, 0x00, 0x01, 0x12, 0x03, 0x03, 0xe8, 0x2f, 0x33, 0x57, 0xbe,
    0x65, 0x5e, 0x4d, 0x80, 0x2d, 0x13, 0xb9, 0xa1, 0x4c, 0xb5, 0x99, 0x8f, 0x52, 0x66, 0xcb, 0x49,
    0xc7, 0xbe, 0x76, 0xe2, 0x27, 0xe7, 0x55, 0x15, 0x06, 0x36, 0xb1, 0x20, 0x83, 0xfe, 0xff, 0xf9,
    0x43, 0x07, 0x6a, 0x47, 0x87, 0x34, 0x70, 0xd2, 0xe6, 0x59, 0x33, 0x98, 0x7a, 0x21, 0xcf, 0xa2,
    0xea, 0xe7, 0x80, 0x36, 0x5a, 0x03, 0x78, 0x9c, 0xad, 0x14, 0xa5, 0x72, 0x00, 0x14, 0x13, 0x02,
    0x13, 0x01, 0x13, 0x03, 0xc0, 0x2c, 0xc0, 0x2b, 0xcc, 0xa9, 0xc0, 0x30, 0xc0, 0x2f, 0xcc, 0xa8,
    0x00, 0xff, 0x01, 0x00, 0x00, 0xb5, 0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x05, 0x03, 0x04, 0x03,
    0x08, 0x07, 0x08, 0x06, 0x08, 0x05, 0x08, 0x04, 0x06, 0x01, 0x05, 0x01, 0x04, 0x01, 0x00, 0x05,
    0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x18, 0x00,
    0x1d, 0x00, 0x17, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00,
    0x33, 0x00, 0x67, 0x00, 0x65, 0x00, 0x18, 0x00, 0x61, 0x04, 0x23, 0x24, 0x66, 0x08, 0x72, 0x38,
    0xd0, 0xc5, 0xa8, 0x06, 0xcf, 0x7e, 0x69, 0x93, 0x84, 0x73, 0x60, 0x76, 0xdb, 0x87, 0x6b, 0xfb,
    0x4e, 0xed, 0xeb, 0xd2, 0x7a, 0x5c, 0xb4, 0x49, 0x87, 0xe0, 0x10, 0xee, 0xfd, 0x0b, 0x8c, 0x90,
    0xdc, 0x6b, 0xad, 0xbd, 0x59, 0xe1, 0xdd, 0x51, 0xcd, 0xec, 0x29, 0x47, 0xf5, 0xf8, 0xae, 0x0a,
    0xd9, 0x8f, 0x78, 0xd1, 0xca, 0x71, 0x45, 0x2e, 0xe0, 0xf5, 0xaa, 0x27, 0xd0, 0x01, 0x1d, 0x12,
    0xd5, 0x30, 0xc2, 0xaa, 0x6f, 0x5d, 0xe8, 0xe4, 0x2d, 0xc7, 0x3d, 0x15, 0x1e, 0xdb, 0x18, 0xfa,
    0xac, 0x7e, 0x67, 0x55, 0x87, 0xe2, 0xb7, 0x94, 0x98, 0x23, 0x00, 0x2b, 0x00, 0x05, 0x04, 0x03,
    0x04, 0x03, 0x03, 0x00, 0x23, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
];

#[test]
fn test_bt_tcp_blocked() {
    let policy = PeekPolicy {
        block_bt: true,
        require_tls: true,
        ..PeekPolicy::default()
    };
    assert_eq!(
        inspect_tcp_first_packet(BT, &policy),
        PeekDecision::Block(BlockReason::BitTorrent)
    );
    assert_eq!(inspect_tcp_first_packet(BT, &PeekPolicy::default()), ALLOW);
}

#[tokio::test]
async fn test_sleep_2s_then_send_bt_still_blocked() {
    const GREETING: &[u8] = b"server greeting";
    let policy = PeekPolicy {
        block_bt: true,
        ..PeekPolicy::default()
    };
    let (mut client, ingress) = duplex(64);
    let (mut upstream, mut server) = duplex(64);
    let (uplink, mut downlink) = split(ingress);

    let forward_greeting = async {
        server.write_all(GREETING).await.unwrap();
        let mut greeting = [0; GREETING.len()];
        upstream.read_exact(&mut greeting).await.unwrap();
        downlink.write_all(&greeting).await.unwrap();
    };
    let client_exchange = async {
        let mut greeting = [0; GREETING.len()];
        timeout(Duration::from_secs(1), client.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, GREETING);
        sleep(Duration::from_secs(2)).await;
        client.write_all(BT).await.unwrap();
    };
    let (result, (), ()) = timeout(Duration::from_secs(6), async {
        tokio::join!(
            inspect_first_non_empty_client_chunk(uplink, &policy),
            forward_greeting,
            client_exchange
        )
    })
    .await
    .unwrap();

    let (decision, stream) = result.unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::BitTorrent));
    assert_eq!(stream.into_parts().0.as_ref(), BT);
}

#[test]
fn test_bt_udp_dht_blocked_and_dns_allowed() {
    let policy = PeekPolicy {
        block_bt: true,
        require_tls: true,
        block_plain_http: true,
        ..PeekPolicy::default()
    };
    for packet in [
        b"d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t2:aa1:y1:qe".as_slice(),
        b"d1:rd2:id20:abcdefghijklmnopqrste1:t2:aa1:y1:re",
        b"d1:q9:find_node1:t2:aa1:y1:qe",
        b"d1:q9:get_peers1:t2:aa1:y1:qe",
        b"d1:q13:announce_peer1:t2:aa1:y1:qe",
    ] {
        assert_eq!(
            inspect_udp_first_packet(packet, &policy),
            PeekDecision::Block(BlockReason::BitTorrent)
        );
    }
    let dns =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04peek\x07example\x00\x00\x01\x00\x01";
    assert_eq!(inspect_udp_first_packet(dns, &policy), ALLOW);
    assert_eq!(inspect_udp_first_packet(b"d1:q", &policy), ALLOW);
}

#[test]
fn test_plain_http_blocked() {
    let mut policy = PeekPolicy {
        block_plain_http: true,
        ..PeekPolicy::default()
    };
    let blocked = PeekDecision::Block(BlockReason::PlainHttp);
    for method in [
        "GET",
        "POST",
        "PUT",
        "DELETE",
        "HEAD",
        "OPTIONS",
        "PATCH",
        "CONNECT",
        "TRACE",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    ] {
        assert_eq!(
            inspect_tcp_first_packet(format!("{method} / HTTP/1.1\r\n\r\n").as_bytes(), &policy),
            blocked
        );
    }

    policy.allow_http_websocket = true;
    let body = b"GET / HTTP/1.1\r\nX-Upgrade: websocket\r\n\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n";
    assert_eq!(inspect_tcp_first_packet(body, &policy), blocked);
    let mut oversized = b"GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
        Sec-WebSocket-Key: a2V5\r\nSec-WebSocket-Version: 13\r\nX-Pad: "
        .to_vec();
    oversized.resize(16384, b'a');
    oversized.extend_from_slice(b"\r\n\r\n");
    assert_eq!(inspect_tcp_first_packet(&oversized, &policy), blocked);
}

#[tokio::test]
async fn test_http_websocket_101_fragmented_headers_allowed() {
    let policy = PeekPolicy {
        block_plain_http: true,
        allow_http_websocket: true,
        ..PeekPolicy::default()
    };
    let head = b"GET /socket HTTP/1.1\r\n\
        Host: localhost:8080\r\n\
        Upgrade: h2c/1.0\r\n\
        uPgRaDe:\tWebSocket \t\r\n\
        Connection: keep-alive\r\n\
        CoNNeCtIoN: foo,\t UpGrAdE\t \r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n";
    for end in 1..head.len() {
        assert_eq!(
            inspect_tcp_first_packet(&head[..end], &policy),
            PeekDecision::NeedMoreBytes
        );
    }
    let request = [head.as_slice(), b"\x81\x00"].concat();
    let (mut client, ingress) = duplex(3);
    timeout(Duration::from_secs(2), async {
        let ((), ()) = tokio::join!(
            async {
                client.write_all(&request).await.unwrap();
                client.shutdown().await.unwrap();
            },
            async {
                let (decision, mut replay) = inspect_first_non_empty_client_chunk(ingress, &policy)
                    .await
                    .unwrap();
                assert_eq!(decision, ALLOW);
                let mut bytes = Vec::new();
                replay.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, request);
            }
        );
    })
    .await
    .unwrap();

    let tls_only = PeekPolicy {
        require_tls: true,
        ..policy
    };
    assert_eq!(
        inspect_tcp_first_packet(head, &tls_only),
        PeekDecision::Block(BlockReason::NonTlsTraffic)
    );
}

#[tokio::test]
async fn test_tls_client_hello_sni_extracted() {
    let policy = PeekPolicy {
        require_tls: true,
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    let expected = PeekDecision::Allow {
        sni: Some("peek.example".to_owned()),
    };
    assert_eq!(inspect_tcp_first_packet(HELLO, &policy), expected);

    // Split the handshake header across two records and segment the transport.
    let mut fragmented = Vec::new();
    for part in [&HELLO[5..7], &HELLO[7..]] {
        fragmented.extend_from_slice(&HELLO[..3]);
        fragmented.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
        fragmented.extend_from_slice(part);
    }
    let (mut client, ingress) = duplex(11);
    let writer_bytes = fragmented.clone();
    let writer = tokio::spawn(async move {
        client.write_all(&writer_bytes).await.unwrap();
        client.shutdown().await.unwrap();
    });
    let (decision, mut replay) = timeout(
        Duration::from_secs(3),
        peek_pre_dial_tls(ingress, &policy, true, Duration::from_secs(2)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(decision, expected);
    // Streaming SNI may allow before the last fragment is consumed; the
    // prefixed stream plus the unread remainder must replay every byte.
    let mut replayed = Vec::new();
    replay.read_to_end(&mut replayed).await.unwrap();
    writer.await.unwrap();
    assert_eq!(replayed, fragmented);
}

#[test]
fn test_websocket_exemption_rejects_control_bytes() {
    let policy = PeekPolicy {
        block_plain_http: true,
        allow_http_websocket: true,
        ..PeekPolicy::default()
    };
    for fields in [
        b"Upgrade:\x0cwebsocket\r\nConnection: upgrade\r\n".as_slice(),
        b"Upgrade: websocket\r\nConnection: upgrade\r\r\n",
        b"Upgrade: websocket\r\nConnection: upgrade\r\nX-Test: a\x00b\r\n",
        b"Upgrade: websocket\r\nConnection: upgrade\r\nX-Test: a\x7fb\r\n",
    ] {
        let request = [
            b"GET /socket HTTP/1.1\r\n",
            fields,
            b"Sec-WebSocket-Key: a2V5\r\nSec-WebSocket-Version: 13\r\n",
            b"\r\n",
        ]
        .concat();
        assert_eq!(
            inspect_tcp_first_packet(&request, &policy),
            PeekDecision::Block(BlockReason::PlainHttp),
            "{fields:?}"
        );
    }
}

#[test]
fn test_websocket_exemption_rejects_malformed_headers() {
    let policy = PeekPolicy {
        block_plain_http: true,
        allow_http_websocket: true,
        ..PeekPolicy::default()
    };
    for field in [
        b": empty-name\r\n".as_slice(),
        b"X-Test : space-before-colon\r\n",
        b"X(T): invalid-name\r\n",
        b"\tcontinued: folded-line\r\n",
        b"missing-colon\r\n",
    ] {
        let request = [
            b"GET /socket HTTP/1.1\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
              Sec-WebSocket-Key: a2V5\r\nSec-WebSocket-Version: 13\r\n",
            field,
            b"\r\n",
        ]
        .concat();
        assert_eq!(
            inspect_tcp_first_packet(&request, &policy),
            PeekDecision::Block(BlockReason::PlainHttp),
            "{field:?}"
        );
    }
}

#[test]
fn test_tls_without_sni_rejected_when_configured() {
    let policy = PeekPolicy {
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    assert_eq!(
        inspect_tcp_first_packet(&HELLO_WITHOUT_SNI[..7], &policy),
        PeekDecision::NeedMoreBytes
    );
    assert_eq!(
        inspect_tcp_first_packet(HELLO_WITHOUT_SNI, &policy),
        PeekDecision::Block(BlockReason::EmptySni)
    );
    assert_eq!(
        inspect_tcp_first_packet(HELLO_WITHOUT_SNI, &PeekPolicy::default()),
        ALLOW
    );
    assert_eq!(inspect_tcp_first_packet(b"opaque", &policy), ALLOW);
}

#[test]
fn test_truncated_and_fuzzed_tls_never_panics() {
    let policy = PeekPolicy {
        require_tls: true,
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    for end in 0..HELLO.len() {
        // Once the SNI extension is fully buffered the hello is allowed
        // without waiting for the remaining handshake bytes.
        match inspect_tcp_first_packet(&HELLO[..end], &policy) {
            PeekDecision::NeedMoreBytes => {}
            PeekDecision::Allow { sni } => {
                assert_eq!(sni.as_deref(), Some("peek.example"), "truncated at {end}");
            }
            decision @ PeekDecision::Block(_) => panic!("truncated at {end}: {decision:?}"),
        }
    }
    for offset in 0..HELLO.len() {
        let mut mutated = HELLO.to_vec();
        for value in [0, 1, 0x7f, 0xff] {
            mutated[offset] = value;
            let _ = inspect_tcp_first_packet(&mutated, &policy);
        }
    }
    let mut malformed = HELLO.to_vec();
    malformed[138] = 0xff; // Overstate the SNI extension length.
    assert_eq!(
        inspect_tcp_first_packet(&malformed, &policy),
        PeekDecision::Block(BlockReason::NonTlsTraffic)
    );
    let mut oversized = vec![0x16, 0x03, 0x01, 0x40, 0x00, 0x01];
    oversized.resize(16384, 0);
    assert_eq!(
        inspect_tcp_first_packet(&oversized, &policy),
        PeekDecision::Block(BlockReason::PeekTimeout)
    );
}

#[tokio::test]
async fn test_require_tls_timeout_rejects() {
    let policy = PeekPolicy {
        require_tls: true,
        ..PeekPolicy::default()
    };
    let (mut client, ingress) = duplex(64);
    client.write_all(&HELLO[..7]).await.unwrap();

    let (decision, stream) = peek_pre_dial_tls(ingress, &policy, true, Duration::from_millis(30))
        .await
        .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::PeekTimeout));
    assert_eq!(stream.into_parts().0.as_ref(), &HELLO[..7]);

    let (_idle, ingress) = duplex(64);
    let (decision, stream) = peek_pre_dial_tls(ingress, &policy, true, Duration::from_millis(30))
        .await
        .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::PeekTimeout));
    assert!(stream.into_parts().0.is_empty());

    let (decision, stream) = peek_pre_dial_tls(&b""[..], &policy, true, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::PeekTimeout));
    assert!(stream.into_parts().0.is_empty());
}

#[tokio::test]
async fn test_bt_http_only_releases_tls_like_reply_without_more_bytes() {
    const GREETING: &[u8] = b"greeting";
    for (block_bt, block_plain_http) in [(true, false), (false, true), (true, true)] {
        let policy = PeekPolicy {
            block_bt,
            block_plain_http,
            ..PeekPolicy::default()
        };
        for reply in [b"\x16".as_slice(), b"\x16\x03\x01\x00\x40\x01"] {
            let (mut client, mut ingress) = duplex(64);
            ingress.write_all(GREETING).await.unwrap();
            let mut greeting = [0; GREETING.len()];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, GREETING);
            client.write_all(reply).await.unwrap();

            // The client keeps its write side open and waits for the next server message.
            let mut peek = pin!(inspect_first_non_empty_client_chunk(ingress, &policy));
            let Poll::Ready(result) = peek.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("peek waited for more bytes after the opaque reply {reply:?}");
            };
            let (decision, mut replay) = result.unwrap();
            assert_eq!(decision, ALLOW);
            let mut bytes = vec![0; reply.len()];
            replay.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, reply);
        }
    }
}

#[tokio::test]
async fn test_pre_dial_extracts_sni_when_policy_requires_sni() {
    let policy = PeekPolicy {
        block_bt: true,
        block_plain_http: true,
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    let (mut client, ingress) = duplex(512);
    client.write_all(&HELLO[..7]).await.unwrap();
    let mut peek = pin!(peek_pre_dial_tls(
        ingress,
        &policy,
        true,
        Duration::from_secs(3)
    ));
    assert!(
        peek.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    client.write_all(&HELLO[7..]).await.unwrap();
    let (decision, mut replay) = peek.await.unwrap();
    assert_eq!(
        decision,
        PeekDecision::Allow {
            sni: Some("peek.example".to_owned()),
        }
    );
    client.shutdown().await.unwrap();
    let mut replayed = Vec::new();
    replay.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, HELLO);
}

#[tokio::test]
async fn test_prefixed_stream_preserves_every_byte_and_into_parts() {
    let (mut client, ingress) = duplex(64);
    let policy = PeekPolicy {
        block_bt: true,
        ..PeekPolicy::default()
    };
    client.write_all(b"opaque first chunk").await.unwrap();

    let (decision, mut stream) = inspect_first_non_empty_client_chunk(ingress, &policy)
        .await
        .unwrap();
    assert_eq!(decision, ALLOW);
    stream.write_all(b"reply").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"reply");
    client.write_all(b" and next chunk").await.unwrap();
    client.shutdown().await.unwrap();

    let mut head = [0; 3];
    stream.read_exact(&mut head).await.unwrap();
    let (prefix, mut inner) = stream.into_parts();
    assert_eq!(prefix.as_ref(), b"que first chunk");
    let mut bytes = [head.as_slice(), &prefix].concat();
    inner.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"opaque first chunk and next chunk");
}

#[tokio::test]
async fn test_split_signature_and_eof_fallback() {
    let policy = PeekPolicy {
        block_plain_http: true,
        ..PeekPolicy::default()
    };
    assert_eq!(
        inspect_tcp_first_packet(b"G", &policy),
        PeekDecision::NeedMoreBytes
    );

    let (decision, stream) = inspect_first_non_empty_client_chunk(&b"GE"[..], &policy)
        .await
        .unwrap();
    // A clean EOF after a true signature prefix is classified as that
    // signature, not reported as a peek timeout.
    assert_eq!(decision, PeekDecision::Block(BlockReason::PlainHttp));
    assert_eq!(stream.into_parts().0.as_ref(), b"GE");

    let (decision, stream) = inspect_first_non_empty_client_chunk(&b""[..], &policy)
        .await
        .unwrap();
    assert_eq!(decision, ALLOW);
    assert!(stream.into_parts().0.is_empty());
}

fn websocket_request(
    method: &str,
    http_version: &str,
    include_key: bool,
    include_ws_version: bool,
) -> Vec<u8> {
    let mut request = format!(
        "{method} /chat {http_version}\r\nHost: localhost\r\nUpgrade: websocket\r\n\
         Connection: keep-alive, Upgrade\r\n"
    );
    if include_key {
        request.push_str("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n");
    }
    if include_ws_version {
        request.push_str("Sec-WebSocket-Version: 13\r\n");
    }
    request.push_str("\r\n");
    request.into_bytes()
}

#[test]
fn webdav_methods_blocked_and_websocket_key_host_strict() {
    let policy = PeekPolicy {
        block_plain_http: true,
        allow_http_websocket: true,
        ..PeekPolicy::default()
    };
    let blocked = PeekDecision::Block(BlockReason::PlainHttp);
    for method in [
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    ] {
        assert_eq!(
            inspect_tcp_first_packet(
                format!("{method} /dav HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
                    .as_bytes(),
                &policy
            ),
            blocked,
            "{method}"
        );
        // A valid-looking upgrade cannot smuggle a non-GET WebDAV method.
        assert_eq!(
            inspect_tcp_first_packet(&websocket_request(method, "HTTP/1.1", true, true), &policy),
            blocked,
            "{method}"
        );
    }

    // Compliant handshake: canonical 16-byte key plus a non-empty Host.
    assert_eq!(
        inspect_tcp_first_packet(&websocket_request("GET", "HTTP/1.1", true, true), &policy),
        ALLOW
    );
    for key in [
        "a",
        "a2V5",
        "AAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAA*==",
    ] {
        let request = format!(
            "GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
             Connection: upgrade\r\nSec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        assert_eq!(
            inspect_tcp_first_packet(request.as_bytes(), &policy),
            blocked,
            "key={key}"
        );
    }
    for request in [
        b"GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            .as_slice(),
        b"GET /chat HTTP/1.1\r\nHost:  \r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            .as_slice(),
    ] {
        assert_eq!(inspect_tcp_first_packet(request, &policy), blocked);
    }
}
