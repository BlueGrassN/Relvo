use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use relvo_core::sockopt::{
    SocketOptions, accept_tcp, bind_tcp_listener, bind_udp, connect_tcp, parse_ephemeral_port_range,
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::TcpListener;

const V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);

fn register_listener(listener: std::net::TcpListener) -> TcpListener {
    #[cfg(unix)]
    assert!(SockRef::from(&listener).nonblocking().unwrap());
    TcpListener::from_std(listener).unwrap()
}

#[test]
fn udp_bind_uses_configured_ip_and_returns_nonblocking_socket() {
    let options = SocketOptions {
        bind_ip: Some(V4.ip()),
        recv_buffer_size: Some(16 * 1024),
        send_buffer_size: Some(24 * 1024),
        ..SocketOptions::default()
    };
    let socket = bind_udp(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0), &options).unwrap();
    let reference = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    reference.set_recv_buffer_size(16 * 1024).unwrap();
    reference.set_send_buffer_size(24 * 1024).unwrap();
    let socket_ref = SockRef::from(&socket);
    assert_eq!(
        socket_ref.recv_buffer_size().unwrap(),
        reference.recv_buffer_size().unwrap()
    );
    assert_eq!(
        socket_ref.send_buffer_size().unwrap(),
        reference.send_buffer_size().unwrap()
    );
    let local = socket.local_addr().unwrap();
    assert_eq!(local.ip(), V4.ip());
    assert_ne!(local.port(), 0);
    #[cfg(unix)]
    assert!(socket_ref.nonblocking().unwrap());

    let sender = UdpSocket::bind(V4).unwrap();
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    sender.send_to(b"udp", local).unwrap();
    let mut received = [0; 3];
    let (bytes, source) = socket.recv_from(&mut received).unwrap();
    assert_eq!(source, sender.local_addr().unwrap());
    assert_eq!(&received[..bytes], b"udp");
}

#[test]
fn ipv6_loopback_binds_for_tcp_and_udp() {
    let options = SocketOptions::default();
    let listener = bind_tcp_listener(V6, &options).unwrap();
    let udp = bind_udp(V6, &options).unwrap();
    assert_eq!(listener.local_addr().unwrap().ip(), V6.ip());
    assert_eq!(udp.local_addr().unwrap().ip(), V6.ip());
    assert!(SockRef::from(&listener).only_v6().unwrap());
    assert!(SockRef::from(&udp).only_v6().unwrap());
}

#[tokio::test]
async fn outbound_ipv6_only_switch_controls_mapped_ipv4_connections() {
    let options = SocketOptions::default();
    let listener = register_listener(bind_tcp_listener(V4, &options).unwrap());
    let addr = SocketAddr::new(
        Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
        listener.local_addr().unwrap().port(),
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), connect_tcp(addr, &options))
            .await
            .unwrap()
            .is_err()
    );

    let dual_stack = SocketOptions {
        ipv6_only: false,
        ..options
    };
    let (outbound, (_, peer)) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(
            connect_tcp(addr, &dual_stack),
            accept_tcp(&listener, &options)
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(peer.ip(), V4.ip());
    assert_eq!(outbound.peer_addr().unwrap(), addr);
}

#[tokio::test]
async fn tcp_listener_accepted_and_outbound_use_configured_options() {
    let defaults = SocketOptions::default();
    let listener_options = SocketOptions {
        bind_ip: Some(V4.ip()),
        ..defaults
    };
    let listener = bind_tcp_listener(
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        &listener_options,
    )
    .unwrap();
    assert_eq!(listener.local_addr().unwrap().ip(), V4.ip());
    assert!(SockRef::from(&listener).tcp_nodelay().unwrap());
    let listener = register_listener(listener);

    let options = SocketOptions {
        nodelay: false,
        keepalive: Some(Duration::from_secs(30)),
        recv_buffer_size: Some(16 * 1024),
        send_buffer_size: Some(24 * 1024),
        bind_ip: Some(V4.ip()),
        ..defaults
    };
    let reference = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    reference.set_recv_buffer_size(16 * 1024).unwrap();
    reference.set_send_buffer_size(24 * 1024).unwrap();

    let addr = listener.local_addr().unwrap();
    let (outbound, (accepted, peer)) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(connect_tcp(addr, &options), accept_tcp(&listener, &options))
    })
    .await
    .unwrap()
    .unwrap();

    assert_eq!(peer, outbound.local_addr().unwrap());
    assert_eq!(peer.ip(), V4.ip());
    assert_ne!(peer.port(), 0);
    for stream in [&outbound, &accepted] {
        let socket = SockRef::from(stream);
        assert!(!socket.tcp_nodelay().unwrap());
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.recv_buffer_size().unwrap(),
            reference.recv_buffer_size().unwrap()
        );
        assert_eq!(
            socket.send_buffer_size().unwrap(),
            reference.send_buffer_size().unwrap()
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(30)
        );
    }
}

#[tokio::test]
async fn tcp_defaults_apply_to_outbound_and_accepted_ipv6_connections() {
    let listener_options = SocketOptions {
        nodelay: false,
        ..SocketOptions::default()
    };
    let listener = register_listener(bind_tcp_listener(V6, &listener_options).unwrap());
    let addr = listener.local_addr().unwrap();
    let options = SocketOptions::default();
    let (outbound, (accepted, peer)) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(connect_tcp(addr, &options), accept_tcp(&listener, &options))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(peer.ip(), V6.ip());
    assert_eq!(peer, outbound.local_addr().unwrap());
    assert!(outbound.nodelay().unwrap());
    assert!(accepted.nodelay().unwrap());
}

#[tokio::test]
async fn tcp_source_bind_connects_for_both_families() {
    for loopback in [V4, V6] {
        let options = SocketOptions::default();
        let listener = register_listener(bind_tcp_listener(loopback, &options).unwrap());
        let addr = listener.local_addr().unwrap();
        let source_options = SocketOptions {
            bind_ip: Some(loopback.ip()),
            ..options
        };
        let (outbound, (_, peer)) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(
                connect_tcp(addr, &source_options),
                accept_tcp(&listener, &options)
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(peer, outbound.local_addr().unwrap());
        assert_eq!(peer.ip(), loopback.ip());
        assert_ne!(peer.port(), 0);
    }
}

#[tokio::test]
async fn outbound_rejects_bind_ip_from_the_wrong_family() {
    let options = SocketOptions {
        bind_ip: Some(V6.ip()),
        ..SocketOptions::default()
    };
    assert_eq!(
        connect_tcp(V4, &options).await.unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[cfg(target_os = "linux")]
#[test]
fn reuse_port_must_be_enabled_before_binding_both_sockets() {
    let defaults = SocketOptions::default();
    let options = SocketOptions {
        reuse_port: true,
        ..defaults
    };
    let udp = bind_udp(V4, &options).unwrap();
    let udp_addr = udp.local_addr().unwrap();
    assert!(SockRef::from(&udp).reuse_port().unwrap());
    assert_eq!(
        bind_udp(udp_addr, &defaults).unwrap_err().kind(),
        ErrorKind::AddrInUse
    );
    let second_udp = bind_udp(udp_addr, &options).unwrap();
    assert_eq!(second_udp.local_addr().unwrap(), udp_addr);

    let tcp = bind_tcp_listener(V4, &options).unwrap();
    let tcp_addr = tcp.local_addr().unwrap();
    assert!(SockRef::from(&tcp).reuse_port().unwrap());
    assert_eq!(
        bind_tcp_listener(tcp_addr, &defaults).unwrap_err().kind(),
        ErrorKind::AddrInUse
    );
    let second_tcp = bind_tcp_listener(tcp_addr, &options).unwrap();
    assert_eq!(second_tcp.local_addr().unwrap(), tcp_addr);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn reuse_port_is_rejected_on_other_platforms() {
    let options = SocketOptions {
        reuse_port: true,
        ..SocketOptions::default()
    };
    assert_eq!(
        bind_udp(V4, &options).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        bind_tcp_listener(V4, &options).unwrap_err().kind(),
        ErrorKind::Unsupported
    );
}

#[test]
fn ephemeral_range_parsing_checks_both_inclusive_bounds() {
    assert_eq!(
        parse_ephemeral_port_range("32768\t60999\n").unwrap(),
        32768..=60999
    );
    assert_eq!(
        parse_ephemeral_port_range(" 65535 65535 ").unwrap(),
        65535..=65535
    );
    for invalid in ["", "32768", "1 2 3", "2 1", "0 1", "1 65536", "1 x"] {
        assert_eq!(
            parse_ephemeral_port_range(invalid).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn reads_linux_ephemeral_range() {
    let contents = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
    assert_eq!(
        relvo_core::sockopt::read_ephemeral_port_range().unwrap(),
        parse_ephemeral_port_range(&contents).unwrap()
    );
}
