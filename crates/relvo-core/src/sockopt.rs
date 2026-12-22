use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::ops::RangeInclusive;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
use nix::sys::socket::{setsockopt, sockopt::IpBindAddressNoPort};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream};

/// Low-level socket option helpers.
#[derive(Debug, Default)]
pub struct SockoptModule;

/// Options for native listener, datagram, and TCP stream sockets.
#[derive(Debug, Clone, Copy)]
pub struct SocketOptions {
    /// Disable Nagle's algorithm on TCP sockets. Enabled by default.
    pub nodelay: bool,
    /// Restrict IPv6 sockets to IPv6 traffic. Enabled by default.
    pub ipv6_only: bool,
    /// Allow TCP listeners or UDP sockets to share a bind address on Linux.
    pub reuse_port: bool,
    /// Idle time before the first TCP keepalive probe. None leaves the OS setting.
    pub keepalive: Option<Duration>,
    /// Requested receive buffer size in bytes. The OS may adjust this size.
    pub recv_buffer_size: Option<usize>,
    /// Requested send buffer size in bytes. The OS may adjust this size.
    pub send_buffer_size: Option<usize>,
    /// Override the listen IP or select an outbound TCP source IP.
    pub bind_ip: Option<IpAddr>,
}

impl Default for SocketOptions {
    fn default() -> Self {
        Self {
            nodelay: true,
            ipv6_only: true,
            reuse_port: false,
            keepalive: None,
            recv_buffer_size: None,
            send_buffer_size: None,
            bind_ip: None,
        }
    }
}

/// Process-local clock shared by listener, publication and status write
/// diagnostics. It is never used for deadlines or compared across hosts.
#[must_use]
pub fn listener_elapsed_us() -> u128 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed().as_micros()
}

fn record_bind(protocol: &'static str, port: u16) {
    tracing::debug!(
        target: "relvo_core::listener_timing",
        protocol,
        port,
        monotonic_us = listener_elapsed_us(),
        "listener bind returned"
    );
}

/// Bind a nonblocking TCP listener that can be registered with Tokio.
pub fn bind_tcp_listener(mut addr: SocketAddr, options: &SocketOptions) -> io::Result<TcpListener> {
    addr.set_ip(options.bind_ip.unwrap_or(addr.ip()));
    let socket = new_socket(addr, Type::STREAM, Protocol::TCP, options)?;
    configure_tcp(&socket, options)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    enable_reuse_port(&socket, options.reuse_port)?;
    socket.bind(&addr.into())?;
    record_bind("tcp", addr.port());
    socket.listen(1024)?;
    Ok(socket.into())
}

/// Accept a TCP stream and apply its options before handing it to the forwarder.
pub async fn accept_tcp(
    listener: &tokio::net::TcpListener,
    options: &SocketOptions,
) -> io::Result<(TcpStream, SocketAddr)> {
    let (stream, peer) = listener.accept().await?;
    let socket = SockRef::from(&stream);
    configure_tcp(&socket, options)?;
    configure_buffers(&socket, options)?;
    Ok((stream, peer))
}

/// Connect to a resolved address using a nonblocking socket and optional source IP.
pub async fn connect_tcp(addr: SocketAddr, options: &SocketOptions) -> io::Result<TcpStream> {
    let socket = tcp_connect_socket(addr, options)?;
    TcpSocket::from_std_stream(socket.into())
        .connect(addr)
        .await
}

fn tcp_connect_socket(addr: SocketAddr, options: &SocketOptions) -> io::Result<Socket> {
    let socket = new_socket(addr, Type::STREAM, Protocol::TCP, options)?;
    configure_tcp(&socket, options)?;
    if let Some(ip) = options.bind_ip {
        if ip.is_ipv4() != addr.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP bind IP and destination must use the same IP family",
            ));
        }
        // Defer port selection until connect can use the destination tuple.
        #[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
        check_no_port_result(setsockopt(&socket, IpBindAddressNoPort, &true))?;
        socket.bind(&SocketAddr::new(ip, 0).into())?;
    }
    Ok(socket)
}

#[cfg(all(target_os = "linux", not(target_env = "uclibc")))]
fn check_no_port_result(result: Result<(), nix::errno::Errno>) -> io::Result<()> {
    match result {
        Ok(()) | Err(nix::errno::Errno::ENOPROTOOPT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Bind a nonblocking UDP socket. Request reuse on each member of a Linux reuse group.
pub fn bind_udp(mut addr: SocketAddr, options: &SocketOptions) -> io::Result<UdpSocket> {
    addr.set_ip(options.bind_ip.unwrap_or(addr.ip()));
    let socket = new_socket(addr, Type::DGRAM, Protocol::UDP, options)?;
    enable_reuse_port(&socket, options.reuse_port)?;
    socket.bind(&addr.into())?;
    record_bind("udp", addr.port());
    Ok(socket.into())
}

/// Parse the two inclusive, nonzero bounds from Linux's ephemeral port range.
pub fn parse_ephemeral_port_range(contents: &str) -> io::Result<RangeInclusive<u16>> {
    let mut fields = contents.split_whitespace();
    let start = fields.next().and_then(|field| field.parse::<u16>().ok());
    let end = fields.next().and_then(|field| field.parse::<u16>().ok());
    match (start, end, fields.next()) {
        (Some(start), Some(end), None) if start != 0 && start <= end => Ok(start..=end),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Linux ephemeral port range",
        )),
    }
}

/// Read the effective ephemeral port range for the current Linux network namespace.
pub fn read_ephemeral_port_range() -> io::Result<RangeInclusive<u16>> {
    #[cfg(target_os = "linux")]
    {
        parse_ephemeral_port_range(&std::fs::read_to_string(
            "/proc/sys/net/ipv4/ip_local_port_range",
        )?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "reading the ephemeral port range requires Linux",
        ))
    }
}

fn new_socket(
    addr: SocketAddr,
    kind: Type,
    protocol: Protocol,
    options: &SocketOptions,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    if addr.is_ipv6() {
        socket.set_only_v6(options.ipv6_only)?;
    }
    configure_buffers(&socket, options)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn configure_tcp(socket: &Socket, options: &SocketOptions) -> io::Result<()> {
    socket.set_tcp_nodelay(options.nodelay)?;
    if let Some(idle) = options.keepalive {
        socket.set_tcp_keepalive(&TcpKeepalive::new().with_time(idle))?;
    }
    Ok(())
}

fn configure_buffers(socket: &Socket, options: &SocketOptions) -> io::Result<()> {
    if let Some(size) = options.recv_buffer_size {
        socket.set_recv_buffer_size(size)?;
    }
    if let Some(size) = options.send_buffer_size {
        socket.set_send_buffer_size(size)?;
    }
    Ok(())
}

fn enable_reuse_port(socket: &Socket, enabled: bool) -> io::Result<()> {
    if !enabled {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        socket.set_reuse_port(true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "reuse-port socket groups require Linux",
        ))
    }
}

#[cfg(all(test, target_os = "linux", not(target_env = "uclibc")))]
#[path = "../tests/sockopt/source_port.rs"]
mod tests;
