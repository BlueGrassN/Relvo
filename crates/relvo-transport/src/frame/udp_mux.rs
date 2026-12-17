//! Opt-in RV UDP multiplexing. Frames never carry a client or target address.
//! A truncated or malformed frame is fatal to the entire stream.

use super::MAX_UDP_DGRAM_LEN;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const READY: &[u8; 5] = b"RVUM\x01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Open = 1,
    Data = 2,
    Reply = 3,
    Close = 4,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Packet {
    pub op: Op,
    pub id: u64,
    pub payload: Vec<u8>,
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn validate(op: Op, id: u64, len: usize) -> io::Result<()> {
    if id == 0 || len > MAX_UDP_DGRAM_LEN || (op == Op::Close && len != 0) {
        return Err(invalid("invalid UdpMux association or payload length"));
    }
    Ok(())
}

/// Sent by an authorized endpoint after the entire path opts in.
pub async fn ready<W: AsyncWrite + Unpin + ?Sized>(w: &mut W) -> io::Result<()> {
    w.write_all(READY).await?;
    w.flush().await
}

pub async fn require_ready<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> io::Result<()> {
    let mut buf = [0; READY.len()];
    r.read_exact(&mut buf).await.map_err(|error| {
        io::Error::new(error.kind(), format!("UdpMux not acknowledged: {error}"))
    })?;
    if buf != *READY {
        return Err(invalid("unsupported UdpMux acknowledgement"));
    }
    Ok(())
}

pub async fn write<W: AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    op: Op,
    id: u64,
    payload: &[u8],
) -> io::Result<()> {
    validate(op, id, payload.len())?;
    let mut wire = Vec::with_capacity(11 + payload.len());
    wire.push(op as u8);
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(
        &u16::try_from(payload.len())
            .map_err(|_| invalid("oversized UdpMux payload"))?
            .to_be_bytes(),
    );
    wire.extend_from_slice(payload);
    w.write_all(&wire).await?;
    w.flush().await
}

/// A clean EOF is possible only before the first byte. The caller imposes
/// idle and frame completion deadlines and never resumes a cancelled read.
pub async fn read<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> io::Result<Option<Packet>> {
    let mut first = [0];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let op = match first[0] {
        1 => Op::Open,
        2 => Op::Data,
        3 => Op::Reply,
        4 => Op::Close,
        _ => return Err(invalid("unsupported UdpMux opcode")),
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let id = r.read_u64().await?;
        let len = usize::from(r.read_u16().await?);
        validate(op, id, len)?;
        let mut payload = vec![0; len];
        r.read_exact(&mut payload).await?;
        Ok(Some(Packet { op, id, payload }))
    })
    .await
    .map_err(|_| invalid("incomplete UdpMux frame timed out"))?
}
