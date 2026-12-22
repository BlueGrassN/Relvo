//! E2E-08. Run all cases with `bash scripts/test-loopback-netns.sh mtls-chain`.
//! The fixture translates the final guarded dial to an ephemeral loopback origin.
#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use relvo_core::metrics::RuleMetrics;
use relvo_transport::frame::FrameCmd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

#[path = "mtls_chain/dns.rs"]
mod dns;
#[path = "mtls_chain/mux.rs"]
mod mux;
#[path = "mtls_chain/proxy.rs"]
mod proxy;
#[path = "mtls_chain/reverse.rs"]
mod reverse;
#[path = "mtls_chain/route.rs"]
mod route;

use dns::Dns;
use route::Chain;

const BIND: &str = "127.0.0.1:0";
const HOST: &str = "MiXeD.Origin.example.test.";
const WAIT: Duration = Duration::from_secs(20);
const REQUEST: &[u8] = b"request\0through mTLS";
const REPLY: &[u8] = b"reply\xfffrom origin";

fn fixture() -> Ipv4Addr {
    let expected = std::env::var_os("RELVO_TEST_NETNS")
        .expect("run with bash scripts/test-loopback-netns.sh mtls-chain");
    let actual = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(actual.as_os_str(), expected);
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    let mut names = devices
        .lines()
        .skip(2)
        .map(|line| line.split_once(':').unwrap().0.trim());
    assert_eq!(names.next(), Some("lo"));
    assert_eq!(names.next(), None);
    Ipv4Addr::new(198, 18, 0, 1)
}

async fn assert_stream(stream: &mut TcpStream, expected: &[u8]) {
    let mut data = vec![0; expected.len()];
    stream.read_exact(&mut data).await.unwrap();
    assert_eq!(data, expected);
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0, "expected EOF");
}

fn drain_hops(meters: &[Arc<RuleMetrics>], request: usize, reply: usize) {
    let payload = (request + reply) as u64;
    for (hop, metrics) in meters.iter().enumerate() {
        let raw = if hop == 0 {
            (request as u64, reply as u64)
        } else {
            (0, 0)
        };
        assert_eq!(metrics.wire_totals(), (payload, payload), "live hop {hop}");
        let delta = metrics.drain_delta();
        assert_eq!(
            (delta.wire_rx, delta.wire_tx),
            (payload, payload),
            "hop {hop}"
        );
        assert_eq!((delta.raw_in, delta.raw_out), raw, "hop {hop}");
        assert_eq!(metrics.wire_totals(), (0, 0));
    }
}

async fn tcp(segments: u8) {
    let answer = fixture();
    let dns = Dns::bind().await;
    let origin = TcpListener::bind(BIND).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    dns.observe(answer, async {
        let chain = Chain::start(&dns, segments, FrameCmd::TcpConnect, port, false).await;
        let exchange = async {
            let mut client = TcpStream::connect(chain.ingress).await.unwrap();
            client.set_nodelay(true).unwrap();
            client.write_all(REQUEST).await.unwrap();
            client.shutdown().await.unwrap();
            let (mut service, _) = origin.accept().await.unwrap();
            service.set_nodelay(true).unwrap();
            assert_stream(&mut service, REQUEST).await;
            drain_hops(&chain.meters, REQUEST.len(), 0);
            // The half-closed path must still carry the entire response.
            service.write_all(REPLY).await.unwrap();
            service.shutdown().await.unwrap();
            assert_stream(&mut client, REPLY).await;
            drain_hops(&chain.meters, 0, REPLY.len());
            chain.manager.shutdown().await;
        };
        tokio::join!(exchange, chain.tasks.join_all());
        drain_hops(&chain.meters, 0, 0);
    })
    .await;
}

async fn udp(segments: u8) {
    let answer = fixture();
    let dns = Dns::bind().await;
    let origin = UdpSocket::bind(BIND).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    dns.observe(answer, async {
        let cmd = if segments == 1 {
            FrameCmd::UdpStream
        } else {
            FrameCmd::UdpMux
        };
        let chain = Chain::start(&dns, segments, cmd, port, false).await;
        let exchange = async {
            let client = UdpSocket::bind(BIND).await.unwrap();
            client.connect(chain.ingress).await.unwrap();
            let mut packet = [0; 128];
            let mut previous = None;
            for (request, reply) in [(REQUEST, REPLY), (b"second", b"reply two")] {
                assert_eq!(client.send(request).await.unwrap(), request.len());
                let (size, peer) = origin.recv_from(&mut packet).await.unwrap();
                assert_eq!(&packet[..size], request);
                drain_hops(&chain.meters, request.len(), 0);
                if let Some(last) = previous.replace(peer) {
                    assert_eq!(last, peer, "the same association must be reused");
                }
                assert_eq!(origin.send_to(reply, peer).await.unwrap(), reply.len());
                let size = client.recv(&mut packet).await.unwrap();
                assert_eq!(&packet[..size], reply);
                drain_hops(&chain.meters, 0, reply.len());
            }
            chain.manager.shutdown().await;
        };
        tokio::join!(exchange, chain.tasks.join_all());
        drain_hops(&chain.meters, 0, 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn one_segment_tcp_via_egress_dns() {
    timeout(WAIT, tcp(1))
        .await
        .expect("single-hop TCP timed out");
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn three_segment_tcp_via_egress_dns() {
    timeout(WAIT, tcp(3))
        .await
        .expect("three-hop TCP timed out");
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn one_segment_udp_via_egress_dns() {
    timeout(WAIT, udp(1))
        .await
        .expect("single-hop UDP timed out");
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn three_segment_udp_via_egress_dns() {
    timeout(WAIT, udp(3))
        .await
        .expect("three-hop UDP timed out");
}

/// A real loopback answer must fail even with LAN access enabled.
#[tokio::test]
async fn mtls_via_rejects_loopback_dns_answer_at_egress() {
    timeout(WAIT, async {
        let dns = Dns::bind().await;
        let origin = TcpListener::bind(BIND).await.unwrap();
        let port = origin.local_addr().unwrap().port();
        dns.observe(Ipv4Addr::LOCALHOST, async {
            let chain = Chain::start(&dns, 1, FrameCmd::TcpConnect, port, true).await;
            let mut client = TcpStream::connect(chain.ingress).await.unwrap();
            client.set_nodelay(true).unwrap();
            client.shutdown().await.unwrap();
            tokio::select! {
                biased;
                accepted = origin.accept() => panic!("forbidden target dial: {accepted:?}"),
                _ = chain.tasks.join_all() => chain.manager.shutdown().await,
            }
            drain_hops(&chain.meters, 0, 0);
        })
        .await;
    })
    .await
    .expect("egress rejection timed out");
}
