#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[path = "../src/udp/pktinfo.rs"]
mod pktinfo;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const SECONDARY_LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

#[tokio::test]
async fn ipv4_wildcard_replies_from_secondary_loopback() {
    exchange(Ipv4Addr::UNSPECIFIED.into(), SECONDARY_LOOPBACK.into()).await;
}

#[tokio::test]
async fn ipv6_wildcard_preserves_the_loopback_destination() {
    exchange(Ipv6Addr::UNSPECIFIED.into(), Ipv6Addr::LOCALHOST.into()).await;
}

#[tokio::test]
async fn dual_stack_wildcard_replies_to_a_mapped_ipv4_peer() {
    exchange(Ipv6Addr::UNSPECIFIED.into(), SECONDARY_LOOPBACK.into()).await;
}

#[tokio::test]
async fn mapped_wildcard_replies_from_secondary_loopback() {
    exchange(
        Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().into(),
        SECONDARY_LOOPBACK.into(),
    )
    .await;
}

async fn exchange(wildcard: IpAddr, destination: IpAddr) {
    timeout(Duration::from_secs(3), async {
        let bind = SocketAddr::new(wildcard, 0);
        let subject =
            Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP)).unwrap();
        if bind.is_ipv6() {
            subject.set_only_v6(destination.is_ipv6()).unwrap();
        }
        // Restrict the wildcard socket to loopback before it can receive any packets.
        subject.bind_device(Some(b"lo")).unwrap();
        subject.bind(&bind.into()).unwrap();
        subject.set_nonblocking(true).unwrap();
        let subject: std::net::UdpSocket = subject.into();
        let local = subject.local_addr().unwrap();
        pktinfo::enable(&subject).unwrap();
        let subject = UdpSocket::from_std(subject).unwrap();

        let client_bind = if destination.is_ipv4() {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        } else {
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
        };
        let client = UdpSocket::bind(client_bind).await.unwrap();
        let destination = SocketAddr::new(destination, local.port());
        client.connect(destination).await.unwrap();

        let mut receiver = pktinfo::Receiver::new(local);
        for _ in 0..3 {
            let mut request = [0; 16];
            assert_eq!(client.send(b"request").await.unwrap(), b"request".len());
            let (len, peer, reply) = loop {
                subject.readable().await.unwrap();
                match receiver.try_recv(&subject, &mut request) {
                    Ok(packet) => break packet,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("receive failed: {error}"),
                }
            };
            assert_eq!(&request[..len], b"request");
            assert_eq!(peer, listener_view(local, client.local_addr().unwrap()));

            assert_eq!(
                reply.send_to(&subject, peer, b"reply").unwrap(),
                b"reply".len()
            );
            // The connected client only accepts a datagram from the original destination.
            let mut response = [0; 16];
            let len = client.recv(&mut response).await.unwrap();
            assert_eq!(&response[..len], b"reply");
            assert_eq!(reply.local_addr(), listener_view(local, destination));
        }
    })
    .await
    .expect("loopback request/reply timed out");
}

fn listener_view(listener: SocketAddr, address: SocketAddr) -> SocketAddr {
    if listener.is_ipv6()
        && let SocketAddr::V4(address) = address
    {
        return SocketAddr::from((address.ip().to_ipv6_mapped(), address.port()));
    }
    address
}
