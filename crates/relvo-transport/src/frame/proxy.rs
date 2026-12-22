//! Client origin on an authenticated RV data path. This record is never
//! a dialing instruction. Its version must agree with local egress policy.
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proxy_proto::ProxyProtoMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    client: SocketAddr,
    v2: bool,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid RV proxy origin")
}

fn width(tag: u8) -> io::Result<usize> {
    match tag {
        0x14 | 0x24 => Ok(7),
        0x16 | 0x26 => Ok(19),
        _ => Err(invalid()),
    }
}

impl Origin {
    pub fn new(client: SocketAddr, mode: ProxyProtoMode) -> io::Result<Self> {
        let client = SocketAddr::new(client.ip().to_canonical(), client.port());
        let v2 = match mode {
            ProxyProtoMode::V1Only => false,
            ProxyProtoMode::V2Only => true,
            _ => return Err(invalid()),
        };
        if client.port() == 0 || client.ip().is_unspecified() || client.ip().is_multicast() {
            return Err(invalid());
        }
        Ok(Self { client, v2 })
    }

    #[must_use]
    pub fn client(self) -> SocketAddr {
        self.client
    }

    #[must_use]
    pub fn v2(self) -> bool {
        self.v2
    }

    // One byte (version in the high nibble, IP family in the low),
    // followed by 4 or 16 address bytes and a big-endian port.
    fn encode(self, output: &mut [u8; 19]) -> &[u8] {
        let version = if self.v2 { 0x20 } else { 0x10 };
        let end = match self.client.ip() {
            IpAddr::V4(ip) => {
                output[0] = version | 4;
                output[1..5].copy_from_slice(&ip.octets());
                5
            }
            IpAddr::V6(ip) => {
                output[0] = version | 6;
                output[1..17].copy_from_slice(&ip.octets());
                17
            }
        };
        output[end..end + 2].copy_from_slice(&self.client.port().to_be_bytes());
        &output[..end + 2]
    }

    fn split(bytes: &[u8]) -> io::Result<(Self, &[u8])> {
        let tag = *bytes.first().ok_or_else(invalid)?;
        let len = width(tag)?;
        let (head, payload) = bytes.split_at_checked(len).ok_or_else(invalid)?;
        let ip = match &head[1..len - 2] {
            [a, b, c, d] => IpAddr::from([*a, *b, *c, *d]),
            raw => IpAddr::from(<[u8; 16]>::try_from(raw).map_err(|_| invalid())?),
        };
        if ip.to_canonical() != ip {
            return Err(invalid());
        }
        let port = u16::from_be_bytes([head[len - 2], head[len - 1]]);
        let mode = if tag & 0x20 != 0 {
            ProxyProtoMode::V2Only
        } else {
            ProxyProtoMode::V1Only
        };
        Ok((Self::new(SocketAddr::new(ip, port), mode)?, payload))
    }

    pub async fn read<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<Self> {
        let mut wire = [0; 19];
        wire[0] = reader.read_u8().await?;
        let end = width(wire[0])?;
        reader.read_exact(&mut wire[1..end]).await?;
        Ok(Self::split(&wire[..end])?.0)
    }

    pub async fn write<W: AsyncWrite + Unpin + ?Sized>(self, writer: &mut W) -> io::Result<()> {
        writer.write_all(self.encode(&mut [0; 19])).await
    }

    /// The first datagram must also fit the actual `PPv2` DGRAM header.
    pub fn mux_open(client: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
        let origin = Self::new(client, ProxyProtoMode::V2Only)?;
        origin.check_udp_len(payload.len())?;
        let mut wire = Vec::with_capacity(payload.len() + 19);
        wire.extend_from_slice(origin.encode(&mut [0; 19]));
        wire.extend_from_slice(payload);
        Ok(wire)
    }

    pub fn split_open(wire: &[u8]) -> io::Result<(Self, &[u8])> {
        let (origin, payload) = Self::split(wire)?;
        origin.check_udp_len(payload.len())?;
        Ok((origin, payload))
    }

    fn check_udp_len(self, len: usize) -> io::Result<()> {
        let header = if self.client.is_ipv4() { 28 } else { 52 };
        if !self.v2 || len > super::MAX_UDP_DGRAM_LEN - header {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_proto::ProxyProtoMode::{V1Only, V2Only};

    #[test]
    fn mux_open_budgets_include_wire_header_and_preserve_empty_datagrams() {
        for (address, limit) in [
            ("192.0.2.7:1100", 65_507 - 28),
            ("[2001:db8::2]:1100", 65_507 - 52),
        ] {
            let addr = address.parse().unwrap();
            for len in [0, limit] {
                let payload = vec![3; len];
                let packet = Origin::mux_open(addr, &payload).unwrap();
                let (origin, body) = Origin::split_open(&packet).unwrap();
                assert_eq!(origin.client(), addr);
                assert_eq!(body, payload);
            }
            assert!(Origin::mux_open(addr, &vec![2; limit + 1]).is_err());
        }
    }

    #[tokio::test]
    async fn origin_is_bounded_and_consumes_no_application_bytes() {
        for client in ["192.0.2.7:1245", "[2001:db8::17]:52000"] {
            for mode in [V1Only, V2Only] {
                let client = client.parse().unwrap();
                let origin = Origin::new(client, mode).unwrap();
                let mut wire = vec![];
                origin.write(&mut wire).await.unwrap();
                for end in 0..wire.len() {
                    assert!(Origin::read(&mut &wire[..end]).await.is_err());
                }
                wire.extend_from_slice(b"prefix");
                let mut bytes = wire.as_slice();
                assert_eq!(Origin::read(&mut bytes).await.unwrap(), origin);
                assert_eq!(bytes, b"prefix");
                if mode == V1Only {
                    assert!(Origin::split_open(&wire).is_err());
                } else {
                    assert_eq!(
                        Origin::split_open(&wire).unwrap(),
                        (origin, b"prefix".as_slice())
                    );
                    assert_eq!(Origin::mux_open(client, b"prefix").unwrap(), wire);
                }
            }
        }
        for bad in [
            [0; 7],
            [0x24, 0, 0, 0, 0, 0, 80],
            [0x24, 192, 0, 2, 1, 0, 0],
        ] {
            assert!(Origin::split_open(&bad).is_err());
        }
    }
}
