//! An authenticated path preserves only the admitted client origin. All
//! listeners accept exactly one tunnel, even for two multiplexed clients.
use super::{BIND, Chain, Dns, FrameCmd, REPLY, REQUEST, WAIT, assert_stream, drain_hops, fixture};
use relvo_proto::v1::OutboundProxyProto::{V1, V2};
use relvo_transport::proxy_proto::{encode_ppv1, encode_ppv2, wrap_udp_ppv2};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn tcp_v1_and_v2_preserve_origin_through_three_authenticated_hops() {
    let answer = fixture();
    for mode in [V1, V2] {
        let dns = Dns::bind().await;
        let server = TcpListener::bind(BIND).await.unwrap();
        let port = server.local_addr().unwrap().port();
        timeout(
            WAIT,
            dns.observe(answer, async {
                let chain =
                    Chain::with_proxy(&dns, 3, FrameCmd::TcpConnect, port, false, mode).await;
                let exchange = async {
                    let mut client = TcpStream::connect(chain.ingress).await.unwrap();
                    let source = "192.0.2.30:4567".parse().unwrap();
                    let original = "198.51.100.83:443".parse().unwrap();
                    let destination = SocketAddr::from((answer, port));
                    let (input, output) = if mode == V1 {
                        (
                            encode_ppv2(source, original),
                            encode_ppv1(source, destination),
                        )
                    } else {
                        (
                            encode_ppv1(source, original),
                            encode_ppv2(source, destination),
                        )
                    };
                    let mut wire = input.unwrap().to_vec();
                    wire.extend_from_slice(REQUEST);
                    client.write_all(&wire).await.unwrap();
                    client.shutdown().await.unwrap();
                    let (mut upstream, _) = server.accept().await.unwrap();
                    let mut expected = output.unwrap().to_vec();
                    expected.extend_from_slice(REQUEST);
                    assert_stream(&mut upstream, &expected).await;
                    upstream.write_all(REPLY).await.unwrap();
                    upstream.shutdown().await.unwrap();
                    assert_stream(&mut client, REPLY).await;
                    drain_hops(&chain.meters, REQUEST.len(), REPLY.len());
                    chain.manager.shutdown().await;
                };
                tokio::join!(exchange, chain.tasks.join_all());
            }),
        )
        .await
        .unwrap();
    }
}

async fn udp(cmd: FrameCmd, segments: u8) {
    let answer = fixture();
    let dns = Dns::bind().await;
    let server = UdpSocket::bind(BIND).await.unwrap();
    let port = server.local_addr().unwrap().port();
    dns.observe(answer, async {
        let chain = Chain::with_proxy(&dns, segments, cmd, port, false, V2).await;
        let exchange = async {
            let client = UdpSocket::bind(BIND).await.unwrap();
            client.connect(chain.ingress).await.unwrap();
            let mut buf = [0; 256];
            let denied = wrap_udp_ppv2(
                "203.0.113.13:2222".parse().unwrap(),
                chain.ingress,
                b"blocked",
            )
            .unwrap();
            client.send(&denied).await.unwrap();
            client.send(b"missing").await.unwrap();
            let other = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            let valid = wrap_udp_ppv2(
                "192.0.2.9:1234".parse().unwrap(),
                chain.ingress,
                b"untrusted",
            )
            .unwrap();
            other.send_to(&valid, chain.ingress).await.unwrap();
            assert!(
                timeout(Duration::from_millis(100), server.recv(&mut buf))
                    .await
                    .is_err()
            );
            let count = if cmd == FrameCmd::UdpMux { 2 } else { 1 };
            let mut sockets = [None; 2];
            for round in 0_u8..2 {
                for (index, address) in ["192.0.2.9:1234", "[2001:db8::9]:1234"]
                    .into_iter()
                    .take(count)
                    .enumerate()
                {
                    let src: SocketAddr = address.parse().unwrap();
                    let target = SocketAddr::new(
                        if index == 0 {
                            answer.into()
                        } else {
                            IpAddr::V6(answer.to_ipv6_mapped())
                        },
                        port,
                    );
                    let dst = if index == 0 {
                        chain.ingress
                    } else {
                        "[2001:db8::1]:443".parse().unwrap()
                    };
                    let data = [round, u8::try_from(index).unwrap(), 0, 255];
                    client
                        .send(&wrap_udp_ppv2(src, dst, &data).unwrap())
                        .await
                        .unwrap();
                    let (n, sender) = server.recv_from(&mut buf).await.unwrap();
                    if let Some(previous) = sockets[index].replace(sender) {
                        assert_eq!(sender, previous);
                        assert_eq!(&buf[..n], data);
                    } else {
                        assert_eq!(&buf[..n], wrap_udp_ppv2(src, target, &data).unwrap());
                    }
                    server.send_to(&data, sender).await.unwrap();
                    let n = client.recv(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], data);
                    drain_hops(&chain.meters, data.len(), data.len());
                }
            }
            if count == 2 {
                assert_ne!(sockets[0], sockets[1]);
            }
            chain.manager.shutdown().await;
        };
        tokio::join!(exchange, chain.tasks.join_all());
    })
    .await;
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn udp_stream_injects_only_first_datagram_after_trusted_admission() {
    timeout(WAIT, udp(FrameCmd::UdpStream, 1)).await.unwrap();
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn udp_mux_preserves_two_origins_on_one_tls_wss_tls_stream() {
    timeout(WAIT, udp(FrameCmd::UdpMux, 3)).await.unwrap();
}
