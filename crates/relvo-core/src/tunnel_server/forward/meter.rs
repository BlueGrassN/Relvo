//! Per-direction payload accounting for transparent RV relays.
use relvo_transport::frame::{FrameCmd, MAX_UDP_DGRAM_LEN};

use crate::metrics::RuleMetrics;

#[derive(Clone, Copy)]
pub(in crate::tunnel_server) enum Meter<'a> {
    Off,
    Tcp(&'a RuleMetrics),
    Udp(&'a RuleMetrics, Datagram),
}

impl<'a> Meter<'a> {
    pub(in crate::tunnel_server) fn new(cmd: FrameCmd, metrics: Option<&'a RuleMetrics>) -> Self {
        match (cmd, metrics) {
            (FrameCmd::TcpConnect, Some(m)) => Self::Tcp(m),
            (FrameCmd::UdpStream, Some(m)) => Self::Udp(m, Datagram::default()),
            _ => Self::Off,
        }
    }

    pub(super) fn accepted(&mut self, bytes: &[u8], upload: bool) {
        let (metrics, count) = match self {
            Self::Off => return,
            Self::Tcp(m) => (m, bytes.len()),
            Self::Udp(m, state) => (m, state.accepted(bytes)),
        };
        if count > 0 {
            metrics.record_forwarded(upload, count as u64);
        }
    }
}

/// A transparent relay preserves the exact bytes on the stream. Observe
/// the two-byte RV length without buffering or re-encoding the datagram.
/// Only complete frames count, even if writes split or coalesce frames.
#[derive(Clone, Copy, Default)]
pub(in crate::tunnel_server) struct Datagram {
    first: Option<u8>,
    size: usize,
    remaining: usize,
}

impl Datagram {
    fn accepted(&mut self, mut bytes: &[u8]) -> usize {
        let mut delivered = 0;
        while !bytes.is_empty() {
            if self.remaining == 0 {
                let first = self.first.take().unwrap_or_else(|| {
                    let first = bytes[0];
                    bytes = &bytes[1..];
                    first
                });
                let Some((&second, rest)) = bytes.split_first() else {
                    self.first = Some(first);
                    break;
                };
                bytes = rest;
                self.size = usize::from(u16::from_be_bytes([first, second]));
                self.remaining = self.size;
            }
            let consumed = self.remaining.min(bytes.len());
            self.remaining -= consumed;
            bytes = &bytes[consumed..];
            if self.remaining == 0 && self.size <= MAX_UDP_DGRAM_LEN {
                delivered += self.size;
            }
        }
        delivered
    }
}
