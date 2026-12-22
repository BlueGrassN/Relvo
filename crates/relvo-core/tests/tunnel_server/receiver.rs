//! Real forwarding loops with deliberately bounded writes and live drains.
use std::{future::poll_fn, task::Poll};

use tokio::io::{AsyncReadExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::*;

const LIMIT: Duration = Duration::from_secs(5);

fn drain(metrics: &RuleMetrics, expected: u64) {
    assert_eq!(metrics.wire_totals(), (expected, expected));
    let delta = metrics.drain_delta();
    assert_eq!((delta.raw_in, delta.raw_out), (0, 0));
    assert_eq!((delta.wire_rx, delta.wire_tx), (expected, expected));
    assert_eq!(metrics.wire_totals(), (0, 0));
}

#[tokio::test]
async fn cancellation_preserves_only_accepted_bytes_after_a_short_write() {
    for paced in [false, true] {
        let metrics = RuleMetrics::default();
        let (mut client, mut src) = duplex(128);
        let (mut dst, mut target) = duplex(5);
        client.write_all(b"12345never-delivered").await.unwrap();
        let meter = Meter::new(FrameCmd::TcpConnect, Some(&metrics));
        let buckets = RateBuckets::new(1_000_000, 1_000_000, 64);
        let mut relay = Box::pin(async {
            if paced {
                copy_bidirectional_paced(&mut src, &mut dst, Some(&buckets), Some(LIMIT), meter)
                    .await
            } else {
                copy_bidirectional_counted(&mut src, &mut dst, Some(LIMIT), meter).await
            }
        });
        poll_fn(|cx| {
            assert!(relay.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drain(&metrics, 5);
        drop(relay);
        drop(dst);
        let mut got = Vec::new();
        target.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"12345");
        drain(&metrics, 0);
    }
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    stream.set_nodelay(true).unwrap();
    peer.set_nodelay(true).unwrap();
    (stream, peer)
}

#[tokio::test]
async fn raw_egress_splice_omits_proxy_prefix_and_keeps_pending_usage_on_abort() {
    timeout(LIMIT, async {
        for paced in [false, true] {
            let (mut client, src) = tcp_pair().await;
            let (mut origin, dst) = tcp_pair().await;
            let metrics = Arc::new(RuleMetrics::default());
            let opts = ForwardOpts {
                idle_timeout: Some(LIMIT),
                metrics: Some(metrics.clone()),
                rate_buckets: paced.then(|| Arc::new(RateBuckets::new(1_000_000, 1_000_000, 4096))),
                ..Default::default()
            };
            let task = tokio::spawn(async move {
                let pool = PipePool::new(1, 4096);
                forward_connected_opts(
                    TunnelStream::Raw(src),
                    EgressSocket::Tcp(dst),
                    Bytes::from_static(b"PP"),
                    Some(&pool),
                    opts,
                )
                .await
            });
            let mut header = [0; 2];
            origin.read_exact(&mut header).await.unwrap();
            assert_eq!(&header, b"PP");
            drain(&metrics, 0);
            let mut got = vec![0; 65_535];
            client.write_all(&vec![1; got.len()]).await.unwrap();
            origin.read_exact(&mut got).await.unwrap();
            assert!(got.iter().all(|&b| b == 1));
            drain(&metrics, got.len() as u64);
            origin.write_all(b"reply").await.unwrap();
            client.read_exact(&mut got[..5]).await.unwrap();
            assert_eq!(&got[..5], b"reply");
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            drain(&metrics, 5);
            drain(&metrics, 0);
        }
    })
    .await
    .unwrap();
}

#[test]
fn udp_relay_tracks_coalesced_and_fragmented_frames_without_counting_headers() {
    let stream = b"\0\x03abc\0\0\0\x02de\0\x05f";
    for stride in 1..=stream.len() {
        let metrics = RuleMetrics::default();
        let mut meter = Meter::new(FrameCmd::UdpStream, Some(&metrics));
        for chunk in stream.chunks(stride) {
            meter.accepted(chunk, true);
        }
        drain(&metrics, 5);
        meter.accepted(b"ghij", true);
        drain(&metrics, 5);
    }
}

#[test]
fn directional_tcp_meter_preserves_wire_totals() {
    let metrics = RuleMetrics::default();
    metrics.enable_forwarded_directions();
    let mut meter = Meter::new(FrameCmd::TcpConnect, Some(&metrics));
    meter.accepted(b"request", true);
    meter.accepted(b"reply", false);
    let delta = metrics.drain_delta();
    assert_eq!((delta.raw_in, delta.raw_out), (7, 5));
    assert_eq!((delta.wire_rx, delta.wire_tx), (12, 12));
    drain(&metrics, 0);
}

#[tokio::test]
async fn udp_pump_does_not_charge_queued_or_truncated_datagrams() {
    // The peer has room for one complete frame, then only three bytes
    // of a second. A third frame is still queued when the pump is dropped.
    let (stream, mut peer) = duplex(8);
    let (outbound, packets) = mpsc::channel(3);
    let (inbound, _replies) = mpsc::channel(1);
    for bytes in [b"abc".as_slice(), b"defgh", b"ijk"] {
        outbound.try_send(Bytes::from_static(bytes)).unwrap();
    }
    let metrics = RuleMetrics::default();
    let mut pump = Box::pin(crate::udp::pump_with_progress(
        stream,
        packets,
        inbound,
        |size| {
            metrics.add_forwarded(size as u64);
        },
    ));
    poll_fn(|cx| {
        assert!(pump.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drain(&metrics, 3);
    drop(pump);
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"\0\x03abc\0\x05d");
    drain(&metrics, 0);
}

#[tokio::test]
async fn udp_egress_excludes_proxy_prefix_and_oversized_drop() {
    use relvo_transport::frame::{MAX_UDP_DGRAM_LEN, read_udp_dgram, write_udp_dgram};

    timeout(LIMIT, async {
        let (mut client, src) = tcp_pair().await;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        dst.connect(origin.local_addr().unwrap()).await.unwrap();
        let metrics = Arc::new(RuleMetrics::default());
        let opts = ForwardOpts {
            metrics: Some(metrics.clone()),
            ..Default::default()
        };
        let task = tokio::spawn(forward_connected_opts(
            TunnelStream::Raw(src),
            EgressSocket::Udp(dst),
            Bytes::from_static(b"PP"),
            None,
            opts,
        ));
        write_udp_dgram(&mut client, &vec![0; MAX_UDP_DGRAM_LEN])
            .await
            .unwrap();
        write_udp_dgram(&mut client, b"data").await.unwrap();
        let mut buf = [0; 16];
        let (n, peer) = origin.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"PPdata");
        drain(&metrics, 4);
        write_udp_dgram(&mut client, b"second").await.unwrap();
        let (n, again) = origin.recv_from(&mut buf).await.unwrap();
        assert_eq!(again, peer);
        assert_eq!(&buf[..n], b"second");
        drain(&metrics, 6);
        origin.send_to(b"ok", peer).await.unwrap();
        let mut reply = Vec::new();
        assert_eq!(
            read_udp_dgram(&mut client, &mut reply).await.unwrap(),
            Some(2)
        );
        assert_eq!(reply, b"ok");
        drain(&metrics, 2);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drain(&metrics, 0);
    })
    .await
    .unwrap();
}
