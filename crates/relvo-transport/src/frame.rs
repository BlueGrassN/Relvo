//! Relvo RV handshake and UDP-over-stream framing.

pub mod proxy;
pub mod udp_mux;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const MAGIC: [u8; 2] = *b"RV";
/// Sole wire format. There is no list of sender-selected destinations.
pub const VERSION: u8 = 2;
pub const DEFAULT_HOP_TTL: u8 = 8;
pub const MAX_TARGET_LEN: usize = 512;
pub const MAX_GRANT_PROOF_LEN: usize = 256;
pub const MAX_UDP_DGRAM_LEN: usize = 65_507;
pub const FLAG_PROXY_PROTO: u8 = 0x01;
pub const FLAG_REVERSE_DIR: u8 = 0x02;
pub const FLAG_HAS_GRANT: u8 = 0x04;

const FIXED_PREFIX_LEN: usize = 38;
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
    /// Zero on the wire for operations without a forwarding plan.
    pub plan: Option<[u8; 16]>,
    pub target: String,
    pub grant: Option<GrantAuth>,
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("invalid local route header")]
    InvalidRouteStage,
    #[error("invalid magic bytes: {0:?}")]
    InvalidMagic([u8; 2]),
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid reserved flags: {0:#010b}")]
    InvalidFlags(u8),
    #[error("hop ttl exhausted (must be >= 1)")]
    HopTtlExhausted,
    #[error("unknown command: {0:#04x}")]
    UnknownCommand(u8),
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

fn validate_plan(
    plan: Option<[u8; 16]>,
    flags: u8,
    cmd: FrameCmd,
    ttl: u8,
) -> Result<(), FrameError> {
    // Only the first TCP edge of a two-hop plan can carry a scoped
    // authorization. Dispatch authenticates and consumes it before relay.
    let allowed = match (flags, cmd) {
        (0 | FLAG_PROXY_PROTO, FrameCmd::TcpConnect | FrameCmd::UdpMux) => true,
        (FLAG_HAS_GRANT, FrameCmd::TcpConnect) => ttl == 2,
        _ => false,
    };
    if plan.is_some_and(|tag| tag == [0; 16] || !allowed) {
        return Err(FrameError::InvalidRouteStage);
    }
    Ok(())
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

/// Validate the complete header before writing any bytes.
pub async fn write_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &RvFrameHeader,
) -> Result<(), FrameError> {
    validate_flags_and_ttl(frame.flags, frame.hop_ttl)?;
    validate_plan(frame.plan, frame.flags, frame.cmd, frame.hop_ttl)?;
    if (frame.flags & FLAG_HAS_GRANT != 0) != frame.grant.is_some() {
        return Err(FrameError::GrantFlagMismatch);
    }

    let mut wire =
        Vec::with_capacity(FIXED_PREFIX_LEN + 2 + frame.target.len().min(MAX_TARGET_LEN));
    wire.extend_from_slice(&MAGIC);
    wire.extend_from_slice(&[VERSION, frame.flags, frame.hop_ttl]);
    wire.extend_from_slice(frame.rule_id.as_bytes());
    wire.push(frame.cmd as u8);
    wire.extend_from_slice(&frame.plan.unwrap_or_default());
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

/// Read only the handshake, preserving the first byte of application data.
pub async fn read_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<RvFrameHeader, FrameError> {
    let [a, b, version, flags, hop_ttl] = read_array(reader).await?;
    let magic = [a, b];
    if magic != MAGIC {
        return Err(FrameError::InvalidMagic(magic));
    }
    if version != VERSION {
        return Err(FrameError::UnsupportedVersion(version));
    }
    validate_flags_and_ttl(flags, hop_ttl)?;
    let rule_id = Uuid::from_bytes(read_array(reader).await?);
    let cmd = FrameCmd::from_wire(reader.read_u8().await?)?;
    let tag = read_array(reader).await?;
    let plan = (tag != [0; 16]).then_some(tag);
    validate_plan(plan, flags, cmd, hop_ttl)?;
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
        rule_id,
        cmd,
        plan,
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
