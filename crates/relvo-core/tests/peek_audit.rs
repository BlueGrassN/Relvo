use std::collections::HashMap;
use std::pin::pin;
use std::process::Stdio;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use relvo_core::dns::{DnsPolicy, DnsResolver};
use relvo_core::guard::GuardModule;
use relvo_core::peek::{
    BlockReason, PeekDecision, PeekPolicy, inspect_first_non_empty_client_chunk,
    inspect_tcp_first_packet, inspect_udp_first_packet, peek_pre_dial_tls,
};
use relvo_core::tcp::{TcpConfig, TcpModule};
use relvo_core::{
    ConnectionContext, CoreError, ResolvedHop, RouteDecision, TargetEndpoint, TargetSelector,
    TrafficInterceptor,
};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{DEFAULT_HOP_TTL, FrameCmd, read_header};
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// Live-socket ingress harness shared with `tcp_unit_test.rs`.
include!("tcp_unit/support.rs");

const ALLOW: PeekDecision = PeekDecision::Allow { sni: None };

fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut ext = Vec::with_capacity(4 + data.len());
    ext.extend_from_slice(&kind.to_be_bytes());
    ext.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    ext.extend_from_slice(data);
    ext
}

fn sni_extension(name: &[u8]) -> Vec<u8> {
    let mut list = Vec::with_capacity(3 + name.len());
    list.push(0);
    list.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
    list.extend_from_slice(name);
    let mut data = Vec::with_capacity(2 + list.len());
    data.extend_from_slice(&u16::try_from(list.len()).unwrap().to_be_bytes());
    data.extend_from_slice(&list);
    extension(0, &data)
}

fn hello_record(extensions: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend([0x2a; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(extensions);
    let mut hello = vec![0x01];
    let body_len = u32::try_from(body.len()).unwrap();
    hello.extend_from_slice(&body_len.to_be_bytes()[1..]);
    hello.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&u16::try_from(hello.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&hello);
    record
}

// SNI extension first, then a padding extension, so the full handshake stays
// incomplete long after the SNI bytes have arrived. Returns the record and
// the offset just past the SNI extension within it.
fn hello_sni_before_padding(padding_len: usize) -> (Vec<u8>, usize) {
    let sni = sni_extension(b"peek.example");
    let sni_end = 52 + sni.len();
    let mut extensions = sni;
    extensions.extend_from_slice(&extension(21, &vec![0; padding_len]));
    (hello_record(&extensions), sni_end)
}

fn oversized_hello() -> Vec<u8> {
    // One max-size record whose handshake declares far more than the peek cap.
    let mut oversized = vec![0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0x4f, 0x00];
    oversized.resize(20000, 0);
    oversized
}

#[test]
fn early_sni_allows_before_full_handshake_arrives() {
    let policy = PeekPolicy {
        require_tls: true,
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    let (hello, sni_end) = hello_sni_before_padding(512);
    for end in 0..sni_end {
        assert_eq!(
            inspect_tcp_first_packet(&hello[..end], &policy),
            PeekDecision::NeedMoreBytes,
            "truncated at {end}"
        );
    }
    for end in sni_end..=hello.len() {
        assert_eq!(
            inspect_tcp_first_packet(&hello[..end], &policy),
            PeekDecision::Allow {
                sni: Some("peek.example".to_owned()),
            },
            "truncated at {end}"
        );
    }
}

#[tokio::test]
async fn pre_dial_returns_early_sni_without_waiting_for_full_hello() {
    let policy = PeekPolicy {
        require_tls: true,
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    let (hello, sni_end) = hello_sni_before_padding(512);
    let (mut client, ingress) = duplex(256);
    client.write_all(&hello[..sni_end]).await.unwrap();
    let mut peek = pin!(peek_pre_dial_tls(
        ingress,
        &policy,
        true,
        Duration::from_secs(3)
    ));
    let Poll::Ready(result) = peek.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("pre-dial waited for the full ClientHello after the SNI arrived");
    };
    let (decision, stream) = result.unwrap();
    assert_eq!(
        decision,
        PeekDecision::Allow {
            sni: Some("peek.example".to_owned()),
        }
    );
    assert_eq!(stream.into_parts().0.as_ref(), &hello[..sni_end]);
}

#[tokio::test]
async fn pre_dial_without_tls_policy_releases_on_first_chunk() {
    // Neither policy nor caller needs SNI (`need_sni=false`), so the
    // pre-dial must release on the first chunk without a ClientHello wait.
    let policy = PeekPolicy {
        block_bt: true,
        block_plain_http: true,
        ..PeekPolicy::default()
    };
    let (hello, _) = hello_sni_before_padding(0);
    let (mut client, ingress) = duplex(64);
    client.write_all(&hello[..7]).await.unwrap();
    let mut peek = pin!(peek_pre_dial_tls(
        ingress,
        &policy,
        false,
        Duration::from_secs(3)
    ));
    let Poll::Ready(result) = peek.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("optional-SNI pre-dial waited for more ClientHello bytes");
    };
    let (decision, stream) = result.unwrap();
    assert_eq!(decision, ALLOW);
    assert_eq!(stream.into_parts().0.as_ref(), &hello[..7]);
}

#[test]
fn oversized_client_hello_follows_policy_at_peek_cap() {
    let oversized = oversized_hello();
    let require = PeekPolicy {
        require_tls: true,
        ..PeekPolicy::default()
    };
    assert_eq!(
        inspect_tcp_first_packet(&oversized, &require),
        PeekDecision::Block(BlockReason::PeekTimeout)
    );
    let reject = PeekPolicy {
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    assert_eq!(
        inspect_tcp_first_packet(&oversized, &reject),
        PeekDecision::Block(BlockReason::PeekTimeout)
    );
    // Without TLS/SNI enforcement an over-cap hello downgrades to a plain
    // allow instead of a peek timeout.
    assert_eq!(
        inspect_tcp_first_packet(&oversized, &PeekPolicy::default()),
        ALLOW
    );
}

#[tokio::test]
async fn pre_dial_oversized_optional_policy_downgrades_to_allow() {
    let oversized = oversized_hello();
    let policy = PeekPolicy {
        block_bt: true,
        ..PeekPolicy::default()
    };
    let (decision, stream) =
        peek_pre_dial_tls(&oversized[..], &policy, false, Duration::from_secs(3))
            .await
            .unwrap();
    assert_eq!(decision, ALLOW);
    assert!(!stream.into_parts().0.is_empty());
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
fn websocket_upgrade_requires_rfc6455_handshake() {
    let policy = PeekPolicy {
        block_plain_http: true,
        allow_http_websocket: true,
        ..PeekPolicy::default()
    };
    let blocked = PeekDecision::Block(BlockReason::PlainHttp);
    assert_eq!(
        inspect_tcp_first_packet(&websocket_request("GET", "HTTP/1.1", true, true), &policy),
        ALLOW
    );
    let tls_only = PeekPolicy {
        require_tls: true,
        ..policy.clone()
    };
    assert_eq!(
        inspect_tcp_first_packet(&websocket_request("GET", "HTTP/1.1", true, true), &tls_only),
        PeekDecision::Block(BlockReason::NonTlsTraffic)
    );
    for request in [
        websocket_request("POST", "HTTP/1.1", true, true),
        websocket_request("GET", "HTTP/1.0", true, true),
        websocket_request("GET", "HTTP/1.1", false, true),
        websocket_request("GET", "HTTP/1.1", true, false),
        b"GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
          Sec-WebSocket-Key:   \r\nSec-WebSocket-Version: 13\r\n\r\n"
            .to_vec(),
        b"GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
          Sec-WebSocket-Key: a2V5\r\nSec-WebSocket-Version: 12\r\n\r\n"
            .to_vec(),
    ] {
        assert_eq!(inspect_tcp_first_packet(&request, &policy), blocked);
    }
}

#[test]
fn trace_and_h2c_preface_are_plain_http() {
    for allow_http_websocket in [false, true] {
        let policy = PeekPolicy {
            block_plain_http: true,
            allow_http_websocket,
            ..PeekPolicy::default()
        };
        let blocked = PeekDecision::Block(BlockReason::PlainHttp);
        assert_eq!(
            inspect_tcp_first_packet(b"TRACE / HTTP/1.1\r\nHost: x\r\n\r\n", &policy),
            blocked
        );
        assert_eq!(
            inspect_tcp_first_packet(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &policy),
            blocked
        );
        // The method gate applies even to an otherwise valid upgrade request.
        assert_eq!(
            inspect_tcp_first_packet(&websocket_request("TRACE", "HTTP/1.1", true, true), &policy),
            blocked
        );
    }
    let policy = PeekPolicy {
        block_plain_http: true,
        ..PeekPolicy::default()
    };
    for prefix in [
        b"T".as_slice(),
        b"TRACE".as_slice(),
        b"PRI".as_slice(),
        b"PRI * HTTP/2.0\r\n".as_slice(),
    ] {
        assert_eq!(
            inspect_tcp_first_packet(prefix, &policy),
            PeekDecision::NeedMoreBytes,
            "{prefix:?}"
        );
    }
}

#[test]
fn dht_bencode_top_level_detection() {
    let policy = PeekPolicy {
        block_bt: true,
        ..PeekPolicy::default()
    };
    let blocked = PeekDecision::Block(BlockReason::BitTorrent);

    // BEP 44 mutable-data `put`: `a` dictionary carries id/k/seq/sig/v.
    let mut bep44 = b"d1:ad2:id20:abcdefghijklmnopqrst1:k32:".to_vec();
    bep44.extend([7u8; 32]);
    bep44.extend(b"3:seqi1e3:sig64:");
    bep44.extend([9u8; 64]);
    bep44.extend(b"1:v5:helloe1:q3:put1:t2:aa1:y1:qe");

    for packet in [
        // Canonical query/announce packets: `1:a` (a dictionary) sorts first.
        b"d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t2:aa1:y1:qe".as_slice(),
        b"d1:ad2:id20:abcdefghijklmnopqrste1:q9:find_node1:t2:aa1:y1:qe".as_slice(),
        b"d1:ad2:id20:abcdefghijklmnopqrste1:q9:get_peers1:t2:aa1:y1:qe".as_slice(),
        b"d1:ad2:id20:abcdefghijklmnopqrste1:q13:announce_peer1:t2:aa1:y1:qe".as_slice(),
        // Response and error packets.
        b"d1:rd2:id20:abcdefghijklmnopqrste1:t2:aa1:y1:re".as_slice(),
        b"d1:eli201e12:Server errore1:t2:aa1:y1:ee".as_slice(),
        // Literal top-level `ad` key.
        b"d2:adde1:q4:ping1:t2:aa1:y1:qe".as_slice(),
        // Legacy non-canonical queries without an `a` dictionary.
        b"d1:q4:ping1:t2:aa1:y1:qe".as_slice(),
        b"d1:q9:find_node1:t2:aa1:y1:qe".as_slice(),
        b"d1:q9:get_peers1:t2:aa1:y1:qe".as_slice(),
        b"d1:q13:announce_peer1:t2:aa1:y1:qe".as_slice(),
        // BEP 15 tracker-style connect: `a` dictionary plus top-level
        // `action` (and `t`), with no `q`/`y` DHT keys to match earlier rules.
        b"d1:ad2:id20:abcdefghijklmnopqrste6:actioni0e1:t4:abcde".as_slice(),
        // `a` present but not a dictionary: action + transaction still DHT.
        b"d1:a3:foo6:actioni0e11:transaction4:abcde".as_slice(),
        bep44.as_slice(),
    ] {
        assert_eq!(
            inspect_udp_first_packet(packet, &policy),
            blocked,
            "{packet:?}"
        );
    }

    let query = b"d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t2:aa1:y1:qe".as_slice();
    let dns =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04peek\x07example\x00\x00\x01\x00\x01";
    for packet in [
        dns.as_slice(),
        // Valid non-DHT bencode dictionaries stay allowed.
        b"d8:announce11:http://a.bc4:infod6:lengthi1e4:name3:foo6:pieces0:ee".as_slice(),
        b"d1:a3:foo1:q5:world1:t2:aae".as_slice(),
        // `action`/`transaction` without the DHT `a` context stay allowed.
        b"d6:actioni0e1:t4:abcde".as_slice(),
        b"d1:a3:foo6:actioni0e1:t2:aae".as_slice(),
        // Truncated top-level walk, trailing garbage, and malformed values.
        &query[..query.len() - 1],
        b"d1:ai12xe1:y1:qe".as_slice(),
    ] {
        assert_eq!(
            inspect_udp_first_packet(packet, &policy),
            ALLOW,
            "{packet:?}"
        );
    }
    let mut trailing = query.to_vec();
    trailing.push(b'x');
    assert_eq!(inspect_udp_first_packet(&trailing, &policy), ALLOW);
    assert_eq!(
        inspect_udp_first_packet(query, &PeekPolicy::default()),
        ALLOW
    );
}

#[tokio::test]
async fn late_peek_clean_eof_classifies_true_signature_prefixes() {
    let http_policy = PeekPolicy {
        block_plain_http: true,
        ..PeekPolicy::default()
    };
    for input in [
        b"G".as_slice(),
        b"GE".as_slice(),
        b"GET".as_slice(),
        b"GET / HTTP/1.1\r\nHost: x".as_slice(),
    ] {
        let (decision, stream) = inspect_first_non_empty_client_chunk(input, &http_policy)
            .await
            .unwrap();
        assert_eq!(
            decision,
            PeekDecision::Block(BlockReason::PlainHttp),
            "{input:?}"
        );
        assert_eq!(stream.into_parts().0.as_ref(), input);
    }
    let ws_policy = PeekPolicy {
        block_plain_http: true,
        allow_http_websocket: true,
        ..PeekPolicy::default()
    };
    let (decision, _) =
        inspect_first_non_empty_client_chunk(&b"GET /chat HTTP/1.1\r\nHost: x"[..], &ws_policy)
            .await
            .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::PlainHttp));

    let bt_policy = PeekPolicy {
        block_bt: true,
        ..PeekPolicy::default()
    };
    for input in [b"\x13".as_slice(), b"\x13BitTorrent protoco".as_slice()] {
        let (decision, stream) = inspect_first_non_empty_client_chunk(input, &bt_policy)
            .await
            .unwrap();
        assert_eq!(
            decision,
            PeekDecision::Block(BlockReason::BitTorrent),
            "{input:?}"
        );
        assert_eq!(stream.into_parts().0.as_ref(), input);
    }

    let reject_policy = PeekPolicy {
        reject_empty_sni: true,
        ..PeekPolicy::default()
    };
    let (decision, _) = inspect_first_non_empty_client_chunk(&b"\x16\x03"[..], &reject_policy)
        .await
        .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::EmptySni));

    // Empty and opaque clean half-closes keep the server direction usable.
    let (decision, stream) = inspect_first_non_empty_client_chunk(&b""[..], &http_policy)
        .await
        .unwrap();
    assert_eq!(decision, ALLOW);
    assert!(stream.into_parts().0.is_empty());
    let (decision, stream) =
        inspect_first_non_empty_client_chunk(&b"opaque"[..], &PeekPolicy::default())
            .await
            .unwrap();
    assert_eq!(decision, ALLOW);
    assert_eq!(stream.into_parts().0.as_ref(), b"opaque");

    // The pre-dial TLS path keeps its timeout semantics on EOF.
    let tls_policy = PeekPolicy {
        require_tls: true,
        ..PeekPolicy::default()
    };
    let (decision, stream) = peek_pre_dial_tls(
        &b"\x16\x03\x01"[..],
        &tls_policy,
        true,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::PeekTimeout));
    assert_eq!(stream.into_parts().0.as_ref(), b"\x16\x03\x01");
}

#[tokio::test]
async fn pre_dial_optional_sni_timeout_eof_and_cap_downgrade_to_allow() {
    let policy = PeekPolicy {
        block_bt: true,
        block_plain_http: true,
        ..PeekPolicy::default()
    };
    let (hello, _) = hello_sni_before_padding(0);

    // Caller needs SNI for routing but policy does not enforce TLS/SNI:
    // a deadline stall mid-hello downgrades to Allow without SNI.
    let (mut client, ingress) = duplex(64);
    client.write_all(&hello[..7]).await.unwrap();
    let (decision, stream) = peek_pre_dial_tls(ingress, &policy, true, Duration::from_millis(30))
        .await
        .unwrap();
    assert_eq!(decision, ALLOW);
    assert_eq!(stream.into_parts().0.as_ref(), &hello[..7]);

    // Clean EOF mid-hello downgrades the same way.
    let (decision, _) = peek_pre_dial_tls(&hello[..7][..], &policy, true, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(decision, ALLOW);

    // An over-cap hello with no complete SNI downgrades at the cap.
    let oversized = oversized_hello();
    let (decision, _) = peek_pre_dial_tls(&oversized[..], &policy, true, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(decision, ALLOW);

    // Under require_tls the same stall/EOF still blocks at the deadline.
    let require = PeekPolicy {
        require_tls: true,
        ..policy.clone()
    };
    let (decision, _) = peek_pre_dial_tls(&hello[..7][..], &require, true, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::PeekTimeout));

    // A complete SNI in the prefix is still extracted for the caller.
    let (hello, sni_end) = hello_sni_before_padding(512);
    let (decision, _) =
        peek_pre_dial_tls(&hello[..sni_end][..], &policy, true, Duration::from_secs(3))
            .await
            .unwrap();
    assert_eq!(
        decision,
        PeekDecision::Allow {
            sni: Some("peek.example".to_owned()),
        }
    );
}

#[test]
fn utp_syn_detected_and_conservative_negatives_allowed() {
    let policy = PeekPolicy {
        block_bt: true,
        ..PeekPolicy::default()
    };
    let blocked = PeekDecision::Block(BlockReason::BitTorrent);
    // BEP 29 SYN: version 1, type 3, no extension, non-zero timestamp+seq.
    let syn: [u8; 20] = [
        0x13, 0x00, 0x12, 0x34, 0x00, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00,
    ];
    assert_eq!(inspect_udp_first_packet(&syn, &policy), blocked);
    // DATA packet whose sequence is zero still passes via its timestamp.
    let data: [u8; 20] = [
        0x10, 0x00, 0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(inspect_udp_first_packet(&data, &policy), blocked);
    assert_eq!(
        inspect_udp_first_packet(&syn, &PeekPolicy::default()),
        ALLOW
    );

    let dns =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04peek\x07example\x00\x00\x01\x00\x01";
    let mut zero_fields = [0u8; 20];
    zero_fields[0] = 0x13;
    zero_fields[2] = 0x12;
    zero_fields[3] = 0x34;
    let mut bad_extension = syn;
    bad_extension[1] = 0x02;
    let mut bad_version = syn;
    bad_version[0] = 0x23;
    let mut bad_type = syn;
    bad_type[0] = 0x15;
    for packet in [
        dns.as_slice(),
        zero_fields.as_slice(),
        &syn[..19],
        bad_extension.as_slice(),
        bad_version.as_slice(),
        bad_type.as_slice(),
    ] {
        assert_eq!(
            inspect_udp_first_packet(packet, &policy),
            ALLOW,
            "{packet:?}"
        );
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::io::Write as _;
    let mut child = std::process::Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "sha256sum failed");
    let line = std::str::from_utf8(&output.stdout).unwrap();
    let digest = line.split_whitespace().next().unwrap();
    assert_eq!(digest.len(), 64);
    digest.to_owned()
}

/// E2E-15 (sleep bypass): a client that waits 1.6 s before sending a
/// `BitTorrent` handshake header must still be 100% rejected on its first
/// packet — nothing reaches the upstream and the forward ends denied.
#[tokio::test]
async fn live_sleep_1_6s_then_bittorrent_header_is_rejected() {
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig::default();
    config.peek.block_bt = true;
    let (mut client, _, task) =
        connect(ingress(config, route, Arc::new(GuardModule::default()))).await;
    let mut upstream = accept_tunnel(&receiver).await;
    sleep(Duration::from_millis(1600)).await;
    client.write_all(b"\x13B").await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), upstream.read_u8())
            .await
            .is_err(),
        "partial BT header must be held by the peek, not forwarded"
    );
    client.write_all(b"itTorrent protocol").await.unwrap();
    assert!(matches!(
        finish(task).await,
        Err(CoreError::PolicyDenied(_))
    ));
    assert_eq!(
        timeout(WAIT, upstream.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

/// E2E-15 (server-first): a banner-style upstream that speaks first
/// (MySQL greeting shape) is relayed to the client before the client
/// sends anything at all. Scheduling and socket latency remain measurable.
#[tokio::test]
async fn live_server_first_greeting_arrives_before_any_client_bytes() {
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig::default();
    config.peek.block_plain_http = true;
    let (mut client, _, task) =
        connect(ingress(config, route, Arc::new(GuardModule::default()))).await;
    let mut upstream = accept_tunnel(&receiver).await;
    // Protocol version 10, server version, thread id and the first
    // challenge bytes, carried in a packet with sequence number zero.
    let greeting = b"\x17\x00\x00\x00\x0a8.0.37\0\x01\0\0\0abcdefgh\0\x01\x00";
    let started = Instant::now();
    upstream.write_all(greeting).await.unwrap();
    let mut greeting_bytes = vec![0u8; greeting.len()];
    timeout(WAIT, client.read_exact(&mut greeting_bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting_bytes, greeting);
    let elapsed = started.elapsed();
    eprintln!("server_first_greeting_ns={}", elapsed.as_nanos());
    assert!(
        elapsed < Duration::from_millis(100),
        "server-first greeting took {elapsed:?}"
    );
    assert!(
        timeout(Duration::from_millis(50), upstream.read_u8())
            .await
            .is_err(),
        "no client bytes may arrive before the client sends any"
    );
    client.write_all(b"client-after-greeting").await.unwrap();
    let mut first = vec![0u8; 21];
    timeout(WAIT, upstream.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, b"client-after-greeting");
    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, upstream.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest, [] as [u8; 0]);
    upstream.write_all(b"bye").await.unwrap();
    upstream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"bye");
    finish(task).await.unwrap();
}

/// E2E-15 (post-allow integrity): after the peek allows the first chunk
/// (a TLS `ClientHello` record), a full 1 MiB stream must arrive byte-exact
/// — SHA-256 of the sent stream equals SHA-256 of the received stream.
#[tokio::test]
async fn live_post_allow_one_mib_stream_sha256_matches() {
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig::default();
    config.peek.block_bt = true;
    config.peek.block_plain_http = true;
    let (mut client, _, task) =
        connect(ingress(config, route, Arc::new(GuardModule::default()))).await;
    let mut upstream = accept_tunnel(&receiver).await;
    let hello = hello_record(&sni_extension(b"peek.example"));
    let payload: Vec<u8> = (0..=255u8).cycle().take(1024 * 1024).collect();
    let mut sent = hello.clone();
    sent.extend_from_slice(&payload);
    client.write_all(&hello).await.unwrap();
    client.write_all(&payload).await.unwrap();
    client.shutdown().await.unwrap();
    let mut stream_bytes = Vec::new();
    timeout(WAIT, upstream.read_to_end(&mut stream_bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream_bytes.len(), sent.len());
    assert_eq!(stream_bytes, sent);
    assert_eq!(sha256_hex(&stream_bytes), sha256_hex(&sent));
    upstream.write_all(b"done").await.unwrap();
    upstream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"done");
    finish(task).await.unwrap();
}

#[tokio::test]
async fn mandatory_pre_dial_tls_and_complete_sni_obey_exact_two_kib_boundary() {
    use relvo_core::peek::inspect_complete_sni;
    let fixed = hello_sni_before_padding(0).0.len();
    let policy = PeekPolicy {
        require_tls: true,
        reject_empty_sni: true,
        ..Default::default()
    };
    for length in [2047, 2048, 2049] {
        let (hello, _) = hello_sni_before_padding(length - fixed);
        assert_eq!(hello.len(), length);
        let expected = if length <= 2048 {
            PeekDecision::Allow {
                sni: Some("peek.example".into()),
            }
        } else {
            PeekDecision::Block(BlockReason::PeekTimeout)
        };
        assert_eq!(inspect_complete_sni(&hello), expected);
        let (decision, stream) =
            peek_pre_dial_tls(hello.as_slice(), &policy, true, Duration::from_secs(1))
                .await
                .unwrap();
        assert_eq!(decision, expected);
        assert!(stream.into_parts().0.len() <= 2048);
    }
    let (mut client, server) = duplex(64);
    client.write_all(&[0x16, 3, 1, 0, 40]).await.unwrap();
    let (decision, _) = peek_pre_dial_tls(server, &policy, true, Duration::from_millis(25))
        .await
        .unwrap();
    assert_eq!(decision, PeekDecision::Block(BlockReason::PeekTimeout));
}
