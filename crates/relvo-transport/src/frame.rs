//! Unified Relvo RV v1 handshake and UDP-over-stream framing.

pub mod udp_mux;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const MAGIC: [u8; 2] = *b"RV";
pub const VERSION_V1: u8 = 0x01;
pub const DEFAULT_HOP_TTL: u8 = 8;
pub const MAX_REMAINING_HOPS: usize = 7;
pub const MAX_TARGET_LEN: usize = 512;
pub const MAX_GRANT_PROOF_LEN: usize = 256;
pub const MAX_UDP_DGRAM_LEN: usize = 65_507;
pub const FLAG_PROXY_PROTO: u8 = 0x01;
pub const FLAG_REVERSE_DIR: u8 = 0x02;
pub const FLAG_HAS_GRANT: u8 = 0x04;

const FIXED_PREFIX_LEN: usize = 23;
const KNOWN_FLAGS: u8 = FLAG_PROXY_PROTO | FLAG_REVERSE_DIR | FLAG_HAS_GRANT;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameCmd {
    TcpConnect = 0x01,
    UdpStream = 0x02,
    UdpMux = 0x03,
    DiagEcho = 0x10,
    DiagThroughput = 0x11,
}

impl FrameCmd {
    fn from_wire(code: u8) -> Result<Self, FrameError> {
        match code {
            0x01 => Ok(Self::TcpConnect),
            0x02 => Ok(Self::UdpStream),
            0x03 => Ok(Self::UdpMux),
            0x10 => Ok(Self::DiagEcho),
            0x11 => Ok(Self::DiagThroughput),
            _ => Err(FrameError::UnknownCommand(code)),
        }
    }

    fn target_min_len(self) -> usize {
        usize::from(matches!(
            self,
            Self::TcpConnect | Self::UdpStream | Self::UdpMux
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHopSpec {
    pub next_node_id: Uuid,
    pub scheme_code: u8,
    pub endpoint: String,
    /// A zero-length wire field decodes as None.
    pub via_endpoint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantAuth {
    pub grant_id: Uuid,
    pub proof: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RvFrameHeader {
    pub flags: u8,
    pub hop_ttl: u8,
    pub rule_id: Uuid,
    pub cmd: FrameCmd,
    pub remaining_hops: Vec<NextHopSpec>,
    pub target: String,
    pub grant: Option<GrantAuth>,
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("invalid magic bytes: {0:?}")]
    InvalidMagic([u8; 2]),
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid reserved flags: {0:#010b}")]
    InvalidFlags(u8),
    #[error("hop ttl exhausted (must be >= 1)")]
    HopTtlExhausted,
    #[error("too many remaining hops: {0}")]
    TooManyHops(usize),
    #[error("unknown command: {0:#04x}")]
    UnknownCommand(u8),
    #[error("unassigned hop scheme code: {0:#04x}")]
    InvalidSchemeCode(u8),
    #[error("invalid endpoint or target length: {0}")]
    InvalidAddrLen(usize),
    #[error("address is not valid utf-8")]
    InvalidAddrUtf8,
    #[error("grant presence mismatches FLAG_HAS_GRANT")]
    GrantFlagMismatch,
    #[error("invalid grant proof length: {0}")]
    InvalidGrantProofLen(usize),
    #[error("udp datagram too large: {0}")]
    DatagramTooLarge(usize),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

fn validate_flags_and_ttl(flags: u8, hop_ttl: u8) -> Result<(), FrameError> {
    if flags & !KNOWN_FLAGS != 0 {
        return Err(FrameError::InvalidFlags(flags));
    }
    if hop_ttl == 0 {
        return Err(FrameError::HopTtlExhausted);
    }
    Ok(())
}

fn validate_scheme_code(code: u8) -> Result<(), FrameError> {
    if matches!(code, 0x01..=0x04 | 0x10..=0xff) {
        return Ok(());
    }
    Err(FrameError::InvalidSchemeCode(code))
}

fn addr_len(len: usize, min: usize) -> Result<u16, FrameError> {
    if !(min..=MAX_TARGET_LEN).contains(&len) {
        return Err(FrameError::InvalidAddrLen(len));
    }
    u16::try_from(len).map_err(|_| FrameError::InvalidAddrLen(len))
}

fn proof_len(len: usize) -> Result<u16, FrameError> {
    if !(1..=MAX_GRANT_PROOF_LEN).contains(&len) {
        return Err(FrameError::InvalidGrantProofLen(len));
    }
    u16::try_from(len).map_err(|_| FrameError::InvalidGrantProofLen(len))
}

fn append_field(wire: &mut Vec<u8>, len: u16, field: &[u8]) {
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(field);
}

async fn read_array<const N: usize, R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<[u8; N], FrameError> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn read_addr<R: AsyncRead + Unpin>(reader: &mut R, min: usize) -> Result<String, FrameError> {
    let len = addr_len(usize::from(reader.read_u16().await?), min)?;
    let mut bytes = [0; MAX_TARGET_LEN];
    let addr = &mut bytes[..usize::from(len)];
    reader.read_exact(addr).await?;
    let text = std::str::from_utf8(addr).map_err(|_| FrameError::InvalidAddrUtf8)?;
    Ok(text.to_owned())
}

/// Validates and writes a complete RV v1 header.
pub async fn write_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &RvFrameHeader,
) -> Result<(), FrameError> {
    validate_flags_and_ttl(frame.flags, frame.hop_ttl)?;
    let count = frame.remaining_hops.len();
    if count > MAX_REMAINING_HOPS {
        return Err(FrameError::TooManyHops(count));
    }
    let hop_count = u8::try_from(count).map_err(|_| FrameError::TooManyHops(count))?;
    if (frame.flags & FLAG_HAS_GRANT != 0) != frame.grant.is_some() {
        return Err(FrameError::GrantFlagMismatch);
    }

    for hop in &frame.remaining_hops {
        validate_scheme_code(hop.scheme_code)?;
    }

    let mut wire = Vec::with_capacity(FIXED_PREFIX_LEN);
    wire.extend_from_slice(&MAGIC);
    wire.extend_from_slice(&[VERSION_V1, frame.flags, frame.hop_ttl]);
    wire.extend_from_slice(frame.rule_id.as_bytes());
    wire.extend_from_slice(&[frame.cmd as u8, hop_count]);
    for hop in &frame.remaining_hops {
        let via = hop.via_endpoint.as_deref().unwrap_or_default();
        wire.extend_from_slice(hop.next_node_id.as_bytes());
        wire.push(hop.scheme_code);
        append_field(
            &mut wire,
            addr_len(hop.endpoint.len(), 1)?,
            hop.endpoint.as_bytes(),
        );
        append_field(&mut wire, addr_len(via.len(), 0)?, via.as_bytes());
    }
    append_field(
        &mut wire,
        addr_len(frame.target.len(), frame.cmd.target_min_len())?,
        frame.target.as_bytes(),
    );
    if let Some(grant) = &frame.grant {
        wire.extend_from_slice(grant.grant_id.as_bytes());
        append_field(&mut wire, proof_len(grant.proof.len())?, &grant.proof);
    }

    writer.write_all(&wire).await?;
    Ok(())
}

/// Reads one RV v1 header, leaving the stream positioned at the following payload.
pub async fn read_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<RvFrameHeader, FrameError> {
    let prefix: [u8; FIXED_PREFIX_LEN] = read_array(reader).await?;
    let [
        first,
        second,
        version,
        flags,
        hop_ttl,
        rule_id @ ..,
        cmd,
        count,
    ] = prefix;
    let magic = [first, second];
    if magic != MAGIC {
        return Err(FrameError::InvalidMagic(magic));
    }
    if version != VERSION_V1 {
        return Err(FrameError::UnsupportedVersion(version));
    }
    validate_flags_and_ttl(flags, hop_ttl)?;
    let cmd = FrameCmd::from_wire(cmd)?;
    let count = usize::from(count);
    if count > MAX_REMAINING_HOPS {
        return Err(FrameError::TooManyHops(count));
    }

    let mut remaining_hops = Vec::with_capacity(count);
    for _ in 0..count {
        let next_node_id = Uuid::from_bytes(read_array(reader).await?);
        let scheme_code = reader.read_u8().await?;
        validate_scheme_code(scheme_code)?;
        let endpoint = read_addr(reader, 1).await?;
        let via = read_addr(reader, 0).await?;
        remaining_hops.push(NextHopSpec {
            next_node_id,
            scheme_code,
            endpoint,
            via_endpoint: (!via.is_empty()).then_some(via),
        });
    }
    let target = read_addr(reader, cmd.target_min_len()).await?;
    let grant = if flags & FLAG_HAS_GRANT != 0 {
        let grant_id = Uuid::from_bytes(read_array(reader).await?);
        let len = proof_len(usize::from(reader.read_u16().await?))?;
        let mut proof = vec![0; usize::from(len)];
        reader.read_exact(&mut proof).await?;
        Some(GrantAuth { grant_id, proof })
    } else {
        None
    };

    Ok(RvFrameHeader {
        flags,
        hop_ttl,
        rule_id: Uuid::from_bytes(rule_id),
        cmd,
        remaining_hops,
        target,
        grant,
    })
}

/// Writes a big-endian length and the bytes of one UDP datagram.
pub async fn write_udp_dgram<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), FrameError> {
    if payload.len() > MAX_UDP_DGRAM_LEN {
        return Err(FrameError::DatagramTooLarge(payload.len()));
    }
    let len =
        u16::try_from(payload.len()).map_err(|_| FrameError::DatagramTooLarge(payload.len()))?;
    // One write for length + payload avoids a second segment/record on
    // TCP_NODELAY, TLS, and WSS transports.
    let mut wire = Vec::with_capacity(2 + payload.len());
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(payload);
    writer.write_all(&wire).await?;
    Ok(())
}

/// Reads one UDP datagram into the caller's buffer. EOF between datagrams yields None.
pub async fn read_udp_dgram<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<usize>, FrameError> {
    let mut prefix = [0; 2];
    // Only EOF before the first byte is a clean end of stream.
    if reader.read(&mut prefix[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut prefix[1..]).await?;
    let len = usize::from(u16::from_be_bytes(prefix));
    if len > MAX_UDP_DGRAM_LEN {
        return Err(FrameError::DatagramTooLarge(len));
    }
    buf.resize(len, 0);
    reader.read_exact(buf).await?;
    Ok(Some(len))
}
