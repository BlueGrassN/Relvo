use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use self::ProxyProtoError::InvalidHeader;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use ipnet::IpNet;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

const V1_PREFIX: &[u8] = b"PROXY ";
// HAProxy PPv1 wire limit: the whole line, CRLF included, fits in 107 bytes.
const V1_MAX: usize = 107;
const V2_MAGIC: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const V2_FIXED: usize = 16;
const V2_MAX: usize = 4096;
const UDP_WIRE_MAX: usize = 65_507;
const STREAM: u8 = 1;
const DGRAM: u8 = 2;

/// Proxy Protocol module marker.
#[derive(Debug, Default, Clone)]
pub struct ProxyProtoModule;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtoMode {
    #[default]
    Off,
    /// Require a header and accept either supported version.
    AutoAccept,
    V1Only,
    V2Only,
}

#[derive(Error)]
pub enum ProxyProtoError {
    #[error("untrusted Proxy Protocol peer")]
    UntrustedPeer(IpAddr),
    #[error("Proxy Protocol header read timed out")]
    Timeout,
    #[error("invalid Proxy Protocol header")]
    InvalidHeader,
    #[error("Proxy Protocol header exceeds the length limit")]
    HeaderTooLong,
    #[error("Proxy Protocol UDP datagram exceeds the wire length limit")]
    DatagramTooLong,
    #[error("Proxy Protocol source and destination IP families differ")]
    AddressFamilyMismatch,
    #[error(transparent)]
    Io(#[from] io::Error),
}

// Debug-formatted error chains must not expose denied client addresses.
impl std::fmt::Debug for ProxyProtoError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

#[derive(Debug, Default)]
pub struct InboundProxyResult {
    /// Claimed source, when the trusted header supplies one.
    pub client_addr: Option<SocketAddr>,
    /// Payload already read from the stream. Forward it before reading more.
    pub leftover: Bytes,
}

/// Match a CIDR against canonical socket addresses. Only networks fully
/// contained in `::ffff:0:0/96` authorize mapped and native IPv4 peers.
/// Broader IPv6 networks, including `::/0`, grant only native IPv6 access.
#[must_use]
pub fn canonical_network(network: IpNet) -> IpNet {
    if let IpNet::V6(v6) = network
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.network().to_ipv4_mapped()
        && let Ok(net) = IpNet::new(IpAddr::V4(v4), v6.prefix_len() - 96)
    {
        net
    } else {
        network
    }
}

#[must_use]
pub fn is_trusted_proxy(peer_ip: IpAddr, trusted: &[IpNet]) -> bool {
    let ip = peer_ip.to_canonical();
    trusted
        .iter()
        .any(|&network| canonical_network(network).contains(&ip))
}

fn verify_peer(peer_addr: SocketAddr, trusted: &[IpNet]) -> Result<(), ProxyProtoError> {
    let ip = peer_addr.ip();
    is_trusted_proxy(ip, trusted)
        .then_some(())
        .ok_or(ProxyProtoError::UntrustedPeer(ip))
}

/// Read a required header under a single deadline. Pass the actual transport
/// peer address and discard the stream if parsing fails.
pub async fn read_inbound_proxy_proto<R: AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
    peer_addr: SocketAddr,
    mode: ProxyProtoMode,
    trusted: &[IpNet],
    timeout: Duration,
) -> Result<InboundProxyResult, ProxyProtoError> {
    if mode == ProxyProtoMode::Off {
        return Ok(InboundProxyResult::default());
    }
    verify_peer(peer_addr, trusted)?;
    tokio::time::timeout(timeout, read_header(stream, mode))
        .await
        .map_err(|_| ProxyProtoError::Timeout)?
}

async fn read_header<R: AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
    mode: ProxyProtoMode,
) -> Result<InboundProxyResult, ProxyProtoError> {
    let mut buffer = vec![0; V2_FIXED + V2_MAX];
    let mut used = 0;
    let v1_only = mode == ProxyProtoMode::V1Only;
    let limit = if v1_only { V1_MAX } else { V2_FIXED };
    read_more(stream, &mut buffer[..limit], &mut used).await?;
    let (end, client_addr) = if v1_only || (mode == ProxyProtoMode::AutoAccept && buffer[0] == b'P')
    {
        read_v1(stream, &mut buffer[..V1_MAX], &mut used).await?
    } else {
        if !V2_MAGIC.starts_with(&buffer[..used.min(V2_MAGIC.len())]) {
            return Err(InvalidHeader);
        }
        stream.read_exact(&mut buffer[used..V2_FIXED]).await?;
        used = V2_FIXED;
        let header = V2Header::parse(&buffer[..used])?;
        while used < header.end {
            read_more(stream, &mut buffer, &mut used).await?;
        }
        let end = header.end;
        let endpoints = header.endpoints(&buffer[V2_FIXED..end], STREAM)?;
        (end, endpoints.map(|(src, _)| src))
    };
    Ok(InboundProxyResult {
        client_addr,
        leftover: Bytes::copy_from_slice(&buffer[end..used]),
    })
}

async fn read_more<R: AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
    buffer: &mut [u8],
    used: &mut usize,
) -> Result<(), ProxyProtoError> {
    let read = stream.read(&mut buffer[*used..]).await?;
    if read == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    *used += read;
    Ok(())
}

async fn read_v1<R: AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
    buffer: &mut [u8],
    used: &mut usize,
) -> Result<(usize, Option<SocketAddr>), ProxyProtoError> {
    loop {
        let input = &buffer[..*used];
        if !V1_PREFIX.starts_with(&input[..input.len().min(V1_PREFIX.len())]) {
            return Err(InvalidHeader);
        }
        if let Some(lf) = input.iter().position(|&byte| byte == b'\n') {
            let line = input[..=lf].strip_suffix(b"\r\n").ok_or(InvalidHeader)?;
            return Ok((lf + 1, parse_v1(line)?));
        }
        if *used == V1_MAX {
            return Err(ProxyProtoError::HeaderTooLong);
        }
        read_more(stream, buffer, used).await?;
    }
}

fn parse_v1(line: &[u8]) -> Result<Option<SocketAddr>, ProxyProtoError> {
    let text = std::str::from_utf8(line).map_err(|_| InvalidHeader)?;
    let mut fields = text.split(' ').skip(1);
    let family = fields.next().ok_or(InvalidHeader)?;
    if family == "UNKNOWN" && line.iter().all(|byte| matches!(byte, b' '..=b'~')) {
        return Ok(None);
    }
    let mut field = || fields.next().ok_or(InvalidHeader);
    let (src, dst, src_port, dst_port) = (field()?, field()?, field()?, field()?);
    if fields.next().is_some() {
        return Err(InvalidHeader);
    }
    let source = src.parse::<IpAddr>().map_err(|_| InvalidHeader)?;
    let destination = dst.parse::<IpAddr>().map_err(|_| InvalidHeader)?;
    match (family, source, destination) {
        ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_)) => {}
        _ => return Err(InvalidHeader),
    }
    parse_port(dst_port)?;
    Ok(Some(SocketAddr::new(
        source.to_canonical(),
        parse_port(src_port)?,
    )))
}

fn parse_port(field: &str) -> Result<u16, ProxyProtoError> {
    if (field.len() > 1 && field.starts_with('0'))
        || !field.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(InvalidHeader);
    }
    field.parse().map_err(|_| InvalidHeader)
}

type Endpoints = (SocketAddr, SocketAddr);

struct V2Header {
    end: usize,
    // LOCAL carries opaque bytes. PROXY carries a fixed address block then TLVs.
    address_len: Option<usize>,
    transport: u8,
}

impl V2Header {
    fn parse(input: &[u8]) -> Result<Self, ProxyProtoError> {
        let Some([command, family, len_hi, len_lo, ..]) = input.strip_prefix(V2_MAGIC) else {
            return Err(InvalidHeader);
        };
        let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        if len > V2_MAX {
            return Err(ProxyProtoError::HeaderTooLong);
        }
        let address_len = match (*command, *family) {
            (0x20, _) => None,
            (0x21, 0x00) => Some(0),
            (0x21, 0x11 | 0x12) => Some(12),
            (0x21, 0x21 | 0x22) => Some(36),
            (0x21, 0x31 | 0x32) => Some(216), // UNIX endpoints carry no IP.
            _ => return Err(InvalidHeader),
        };
        if address_len.is_some_and(|width| len < width) {
            return Err(InvalidHeader);
        }
        Ok(Self {
            end: V2_FIXED + len,
            address_len,
            transport: family & 0x0f,
        })
    }

    fn endpoints(&self, body: &[u8], transport: u8) -> Result<Option<Endpoints>, ProxyProtoError> {
        let Some(width) = self.address_len else {
            return Ok(None);
        };
        let (mut address, mut tlvs) = body.split_at(width);
        while !tlvs.is_empty() {
            let [_, hi, lo, value @ ..] = tlvs else {
                return Err(InvalidHeader);
            };
            let len = usize::from(u16::from_be_bytes([*hi, *lo]));
            tlvs = value.get(len..).ok_or(InvalidHeader)?;
        }
        let [src, dst] = match (width, self.transport == transport) {
            (12, true) => std::array::from_fn(|_| IpAddr::from(address.get_u32().to_be_bytes())),
            (36, true) => std::array::from_fn(|_| IpAddr::from(address.get_u128().to_be_bytes())),
            // An IP header on the wrong transport must not silently fall
            // back to the proxy's own address. UNSPEC (width 0) and UNIX
            // (width 216) carry no IP endpoints and stay `Ok(None)`.
            (12 | 36, false) => return Err(InvalidHeader),
            _ => return Ok(None),
        };
        Ok(Some((
            SocketAddr::new(src.to_canonical(), address.get_u16()),
            SocketAddr::new(dst.to_canonical(), address.get_u16()),
        )))
    }
}

/// Encode a mixed-family flow in the IPv6 address family. Only the header
/// representation changes. Admission and dialing use their original IPs.
#[must_use]
pub fn wire_endpoints(
    mut source: SocketAddr,
    mut destination: SocketAddr,
) -> (SocketAddr, SocketAddr) {
    if source.is_ipv4() != destination.is_ipv4() {
        for address in [&mut source, &mut destination] {
            if let IpAddr::V4(v4) = address.ip() {
                address.set_ip(v4.to_ipv6_mapped().into());
            }
        }
    }
    (source, destination)
}

/// Format a TCP v1 header for a same-family pair of IP endpoints.
pub fn encode_ppv1(src: SocketAddr, dst: SocketAddr) -> Result<Bytes, ProxyProtoError> {
    let (src_ip, dst_ip) = (src.ip(), dst.ip());
    let (src_port, dst_port) = (src.port(), dst.port());
    let family = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
        (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
        _ => return Err(ProxyProtoError::AddressFamilyMismatch),
    };
    Ok(Bytes::from(format!(
        "PROXY {family} {src_ip} {dst_ip} {src_port} {dst_port}\r\n"
    )))
}

/// Format a TCP v2 header for a same-family pair of IP endpoints.
pub fn encode_ppv2(src: SocketAddr, dst: SocketAddr) -> Result<Bytes, ProxyProtoError> {
    encode_v2(src, dst, STREAM, &[])
}

/// Prepend a v2 DGRAM header to a single UDP payload.
pub fn wrap_udp_ppv2(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Result<Bytes, ProxyProtoError> {
    encode_v2(src, dst, DGRAM, payload)
}

/// Extract a v2 UDP header after checking the actual datagram sender's IP.
pub fn unwrap_udp_ppv2<'a>(
    packet: &'a [u8],
    peer_addr: SocketAddr,
    trusted: &[IpNet],
) -> Result<(Option<SocketAddr>, &'a [u8]), ProxyProtoError> {
    let (endpoints, payload) = unwrap_udp_ppv2_endpoints(packet, peer_addr, trusted)?;
    Ok((endpoints.map(|(src, _)| src), payload))
}

/// Return the claimed (source, destination) pair and payload from a trusted UDP sender.
/// A valid header without IP endpoints for UDP returns `None` for the pair.
pub fn unwrap_udp_ppv2_endpoints<'a>(
    packet: &'a [u8],
    peer_addr: SocketAddr,
    trusted: &[IpNet],
) -> Result<(Option<Endpoints>, &'a [u8]), ProxyProtoError> {
    verify_peer(peer_addr, trusted)?;
    if packet.len() > UDP_WIRE_MAX {
        return Err(ProxyProtoError::DatagramTooLong);
    }
    let header = V2Header::parse(packet)?;
    let (prefix, payload) = packet.split_at_checked(header.end).ok_or(InvalidHeader)?;
    Ok((header.endpoints(&prefix[V2_FIXED..], DGRAM)?, payload))
}

fn encode_v2(
    src: SocketAddr,
    dst: SocketAddr,
    transport: u8,
    payload: &[u8],
) -> Result<Bytes, ProxyProtoError> {
    let (family, len) = match (src.ip(), dst.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (0x10, 12u16),
        (IpAddr::V6(_), IpAddr::V6(_)) => (0x20, 36),
        _ => return Err(ProxyProtoError::AddressFamilyMismatch),
    };
    let header_len = V2_FIXED + usize::from(len);
    if payload.len() > UDP_WIRE_MAX - header_len {
        return Err(ProxyProtoError::DatagramTooLong);
    }
    let mut wire = BytesMut::with_capacity(header_len + payload.len());
    wire.put_slice(V2_MAGIC);
    wire.put_u8(0x21);
    wire.put_u8(family | transport);
    wire.put_u16(len);
    for ip in [src.ip(), dst.ip()] {
        match ip {
            IpAddr::V4(ip) => wire.put_slice(&ip.octets()),
            IpAddr::V6(ip) => wire.put_slice(&ip.octets()),
        }
    }
    wire.put_u16(src.port());
    wire.put_u16(dst.port());
    wire.put_slice(payload);
    Ok(wire.freeze())
}
