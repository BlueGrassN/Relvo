use super::*;
use nix::{errno::Errno, sys::socket::getsockopt};
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn only_enoprotoopt_permits_an_ordinary_source_bind() {
    check_no_port_result(Err(Errno::ENOPROTOOPT)).unwrap();
    let error = check_no_port_result(Err(Errno::EINVAL)).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(Errno::EINVAL as i32));
}

#[test]
fn tcp_source_port_is_deferred_until_connect_when_supported() {
    for ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
        let loopback = SocketAddr::new(ip, 0);
        let listener = bind_tcp_listener(loopback, &SocketOptions::default()).unwrap();
        let addr = listener.local_addr().unwrap();
        let options = SocketOptions {
            bind_ip: Some(ip),
            ..SocketOptions::default()
        };
        let probe = new_socket(addr, Type::STREAM, Protocol::TCP, &options).unwrap();
        let supported = match setsockopt(&probe, IpBindAddressNoPort, &true) {
            Ok(()) => true,
            Err(Errno::ENOPROTOOPT) => false,
            Err(error) => panic!("probing IP_BIND_ADDRESS_NO_PORT for {ip}: {error}"),
        };
        let socket = tcp_connect_socket(addr, &options).unwrap();
        let before = socket.local_addr().unwrap().as_socket().unwrap();
        assert_eq!(before.ip(), ip);
        if supported {
            assert!(!getsockopt(&listener, IpBindAddressNoPort).unwrap());
            assert!(getsockopt(&socket, IpBindAddressNoPort).unwrap());
            assert_eq!(
                before.port(),
                0,
                "source port was allocated during bind for {ip}"
            );
        } else {
            assert_ne!(
                before.port(),
                0,
                "ordinary bind failed to allocate a port for {ip}"
            );
        }

        socket
            .connect_timeout(&addr.into(), Duration::from_secs(2))
            .unwrap();
        let after = socket.local_addr().unwrap().as_socket().unwrap();
        assert_eq!(after.ip(), ip);
        assert_ne!(after.port(), 0);
        if !supported {
            assert_eq!(after.port(), before.port());
        }
    }
}
