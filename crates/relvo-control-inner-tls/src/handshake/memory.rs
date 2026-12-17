//! The fixture's bounded, in-process TLS carrier. The same queues account for
//! the handshake and all identity records. They implement neither a socket nor
//! a plaintext stream API. Enqueue/flush and peer delivery are separate.

use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    time::Instant,
};

use relvo_public_identity_wire::{FrameReader, IdentityRecord, encode_frame};
use rustls::{Connection, IoState};

use super::{Failure, Pair};

pub(super) const MAX_PENDING: usize = 16_384;
pub(super) const MAX_TOTAL: usize = 65_536;
pub(super) const MAX_STEPS: usize = 256;

#[derive(Default)]
pub(super) struct Queue {
    bytes: VecDeque<u8>,
    total: usize,
    visible: usize,
    pub(super) tiny_chunks: bool,
    #[cfg(test)]
    pub(super) eof: bool,
    #[cfg(test)]
    pub(super) fail_flush: bool,
    #[cfg(test)]
    pub(super) last_alert: usize,
}

impl Queue {
    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[cfg(test)]
    pub(super) fn discard(&mut self) {
        self.bytes.clear();
        self.visible = 0;
    }

    #[cfg(test)]
    pub(super) fn lose_alert_at_eof(&mut self) {
        // Simulate withholding the already encrypted alert, after a real
        // sender flush. The independently sized TLS application flight stays.
        assert!((1..self.bytes.len()).contains(&self.last_alert));
        self.bytes.truncate(self.bytes.len() - self.last_alert);
        self.visible = self.bytes.len();
        self.eof = true;
    }

    fn has_eof(&self) -> bool {
        #[cfg(test)]
        {
            self.eof
        }
        #[cfg(not(test))]
        {
            false
        }
    }
}

impl Write for Queue {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > MAX_PENDING - self.bytes.len() || buf.len() > MAX_TOTAL - self.total {
            return Err(io::Error::other("fixture TLS byte cap"));
        }
        self.bytes.extend(buf);
        self.total += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_flush {
            return Err(io::Error::other("fixture carrier flush failure"));
        }
        self.visible = self.bytes.len();
        Ok(())
    }
}

impl Read for Queue {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.visible == 0 {
            return if self.has_eof() {
                Ok(0)
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            };
        }
        // Deliberately independent of TLS record boundaries.
        let n = buf
            .len()
            .min(if self.tiny_chunks { 17 } else { 193 })
            .min(self.visible);
        let got = self.bytes.read(&mut buf[..n])?;
        self.visible -= got;
        Ok(got)
    }
}

fn feed(dest: &mut Connection, queue: &mut Queue) -> Result<IoState, Failure> {
    dest.read_tls(queue).map_err(|_| Failure::Tls)?;
    dest.process_new_packets().map_err(|_| Failure::Tls)
}

pub(super) fn transfer(
    source: &mut Connection,
    queue: &mut Queue,
    dest: &mut Connection,
) -> Result<bool, Failure> {
    let wrote = source.wants_write();
    if wrote {
        if source
            .write_tls(queue)
            .map_err(|_| Failure::TransportLimit)?
            == 0
        {
            return Err(Failure::Incomplete);
        }
        queue.flush().map_err(|_| Failure::TransportLimit)?;
    }
    if queue.is_empty() {
        return Ok(wrote);
    }
    let state = feed(dest, queue)?;
    if state.plaintext_bytes_to_read() != 0 || state.peer_has_closed() {
        return Err(Failure::Incomplete);
    }
    Ok(true)
}

#[derive(Default)]
pub(super) struct Pump {
    pub(super) to_agent: Queue,
    pub(super) to_panel: Queue,
}

impl Pump {
    pub(super) fn drive(&mut self, pair: &mut Pair) -> Result<(), Failure> {
        for _ in 0..MAX_STEPS {
            pair.within_budget()?;
            let a = transfer(&mut pair.agent, &mut self.to_panel, &mut pair.panel)?;
            let p = transfer(&mut pair.panel, &mut self.to_agent, &mut pair.agent)?;
            if !a && !p {
                if !pair.agent.is_handshaking()
                    && !pair.panel.is_handshaking()
                    && self.to_panel.is_empty()
                    && self.to_agent.is_empty()
                {
                    return Ok(());
                }
                return Err(Failure::Incomplete);
            }
        }
        Err(Failure::TransportLimit)
    }
}

pub(super) fn budget(deadline: Instant) -> Result<(), Failure> {
    if Instant::now() < deadline {
        Ok(())
    } else {
        Err(Failure::Deadline)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Flight {
    Record,
    Final,
}

fn drain(
    source: &mut Connection,
    outbound: &mut Queue,
    deadline: Instant,
) -> Result<usize, Failure> {
    let mut sent = 0;
    for _ in 0..MAX_STEPS {
        budget(deadline)?;
        if !source.wants_write() {
            return Ok(sent);
        }
        let n = source
            .write_tls(outbound)
            .map_err(|_| Failure::TransportLimit)?;
        if n == 0 {
            return Err(Failure::Incomplete);
        }
        sent += n;
    }
    Err(Failure::TransportLimit)
}

pub(super) fn send(
    connection: &mut Connection,
    outbound: &mut Queue,
    record: &IdentityRecord,
    flight: Flight,
    deadline: Instant,
) -> Result<(), Failure> {
    budget(deadline)?;
    if !outbound.is_empty() || connection.wants_write() {
        return Err(Failure::Order);
    }
    let bytes = encode_frame(record).map_err(|_| Failure::Format)?;
    connection
        .writer()
        .write_all(&bytes)
        .map_err(|_| Failure::Tls)?;
    if drain(connection, outbound, deadline)? == 0 {
        return Err(Failure::Incomplete);
    }
    if flight == Flight::Final {
        connection.send_close_notify();
        let n = drain(connection, outbound, deadline)?;
        if n == 0 {
            return Err(Failure::Incomplete);
        }
        #[cfg(test)]
        {
            outbound.last_alert = n;
        }
    }
    outbound.flush().map_err(|_| Failure::TransportLimit)?;
    budget(deadline)
}

pub(super) fn receive(
    connection: &mut Connection,
    inbound: &mut Queue,
    flight: Flight,
    deadline: Instant,
) -> Result<IdentityRecord, Failure> {
    let mut frames = FrameReader::default();
    let mut record = None;
    let mut closed = false;
    for _ in 0..MAX_STEPS {
        budget(deadline)?;
        if inbound.visible == 0 && !inbound.has_eof() {
            break;
        }
        let state = feed(connection, inbound)?;
        let mut plaintext = [0; 64];
        loop {
            budget(deadline)?;
            match connection.reader().read(&mut plaintext) {
                Ok(0) => break,
                Ok(n) => {
                    if record.is_some() {
                        return Err(Failure::Trailing);
                    }
                    let mut chunk = &plaintext[..n];
                    record = frames.read_next(&mut chunk).map_err(|_| Failure::Format)?;
                    if !chunk.is_empty() {
                        return Err(Failure::Trailing);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(Failure::UnauthenticatedClose);
                }
                Err(_) => return Err(Failure::Tls),
            }
        }
        // The rustls packet-processing result is the only authenticated
        // half-close signal. A transport EOF or empty queue is not one.
        if state.peer_has_closed() {
            closed = true;
            // Under the contract, bytes after an authenticated alert are
            // discarded, not delivered to a second protocol.
            inbound.bytes.clear();
            inbound.visible = 0;
            break;
        }
    }
    if inbound.visible != 0 {
        return Err(Failure::TransportLimit);
    }
    frames.end_of_bytes().map_err(|_| Failure::Format)?;
    let record = record.ok_or(Failure::Incomplete)?;
    if (flight == Flight::Final) != closed {
        return Err(Failure::UnauthenticatedClose);
    }
    budget(deadline)?;
    Ok(record)
}
