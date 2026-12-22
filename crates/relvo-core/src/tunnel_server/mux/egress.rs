//! A connected UDP socket for each live id. The event loop only polls
//! readiness in select, retaining a single reply buffer across all clients.
#[cfg(target_os = "linux")]
mod send;

use super::super::{EgressSocket, TunnelStream, denied, forward};
use super::{DEFAULT_IDLE, Permit, SOCKETS, ports::History};
use crate::CoreError;
use crate::guard::validate_resolved_endpoint;
use crate::metrics::{RuleMetrics, UdpSessionGauge};
use crate::sockopt::SocketOptions;
use crate::tcp::pacing::RateBuckets;
use crate::udp::{
    is_transient_udp_error,
    mux::{self, MAX_CLIENTS, bounded},
};
use relvo_transport::frame::{
    FrameCmd, MAX_UDP_DGRAM_LEN,
    proxy::Origin,
    udp_mux::{self, Op, Packet},
};
use std::collections::{BTreeMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until, timeout};

pub(in crate::tunnel_server) struct Destination {
    pub candidates: Vec<SocketAddr>,
    pub proxy: bool,
    pub allow_lan: bool,
    pub opts: SocketOptions,
    pub deadline: std::time::Instant,
    pub idle: Option<Duration>,
    pub buckets: Option<Arc<RateBuckets>>,
    pub metrics: Option<Arc<RuleMetrics>>,
}

struct Client {
    socket: UdpSocket,
    expires: Instant,
    _permit: Permit,
    _gauge: Option<UdpSessionGauge>,
}

struct Egress<'a> {
    path: &'a Permit,
    target: Destination,
    idle: Duration,
    clients: BTreeMap<u64, Client>,
    // Do not reuse a local UDP port within the stream. This also blocks
    // delayed target replies to an old socket reaching its replacement.
    history: History,
    high: u64,
    closing: VecDeque<u64>,
}

pub(in crate::tunnel_server) async fn egress(
    mut stream: TunnelStream,
    path: &Permit,
    target: Destination,
) -> Result<(), CoreError> {
    let io = stream.io();
    timeout(forward::remaining(target.deadline)?, udp_mux::ready(io))
        .await
        .map_err(|_| crate::TransportError::Timeout)??;
    let (reader, mut writer) = tokio::io::split(io);
    let mut state = Egress {
        path,
        idle: target.idle.unwrap_or(DEFAULT_IDLE),
        target,
        clients: BTreeMap::new(),
        history: History::new(),
        high: 0,
        closing: VecDeque::new(),
    };
    mux::with_reader(reader, |rx| state.drive(&mut writer, rx)).await?;
    bounded(writer.shutdown()).await?;
    Ok(())
}

// One waiter per socket, visited round-robin. No per-client receive task,
// queue, or 64 KiB allocation survives a close or stream cancellation.
async fn readable(clients: &BTreeMap<u64, Client>, after: u64) -> (u64, io::Result<()>) {
    poll_fn(|cx| {
        for (&id, client) in clients
            .range((Excluded(after), Unbounded))
            .chain(clients.range(..=after))
        {
            if let Poll::Ready(result) = client.socket.poll_recv_ready(cx) {
                return Poll::Ready((id, result));
            }
        }
        Poll::Pending
    })
    .await
}

impl Egress<'_> {
    async fn open(&mut self, id: u64) -> Result<(), CoreError> {
        if self.clients.len() >= MAX_CLIENTS {
            return Err(denied("UdpMux stream at capacity"));
        }
        let permit = SOCKETS.acquire(self.path.node, 1024, 256)?;
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for &addr in &self.target.candidates {
            for _ in 0..History::PROBES {
                let addr = validate_resolved_endpoint(addr, self.target.allow_lan)?;
                let socket = match forward::dial(addr, &self.target.opts, FrameCmd::UdpStream).await
                {
                    Ok(EgressSocket::Udp(socket)) => socket,
                    Ok(_) => return Err(denied("expected UdpMux datagram socket")),
                    Err(error) => {
                        last = error;
                        break;
                    }
                };
                if !self.history.admit(socket.local_addr()?.port()) {
                    if self.history.exhausted() {
                        return Err(io::Error::from(io::ErrorKind::AddrNotAvailable).into());
                    }
                    continue;
                }
                let metrics = self.target.metrics.as_ref();
                if let Some(metrics) = metrics {
                    metrics.total_conns.add(1);
                }
                self.clients.insert(
                    id,
                    Client {
                        socket,
                        expires: Instant::now() + self.idle,
                        _permit: permit,
                        _gauge: metrics.map(UdpSessionGauge::track),
                    },
                );
                return Ok(());
            }
        }
        Err(last.into())
    }

    fn close(&mut self, id: u64) -> Result<(), CoreError> {
        self.clients.remove(&id);
        // Preserve control order without retaining sockets or datagrams. A
        // peer that won't read CLOSEs cannot grow the control queue forever.
        if self.closing.len() >= MAX_CLIENTS {
            return Err(denied("UdpMux pending close limit reached"));
        }
        self.closing.push_back(id);
        Ok(())
    }

    // Both ends can be writing at the same time. If each waits for its write
    // to finish before draining its eight-frame reader, neither can progress.
    // Keep one write pinned and deliver requests while the peer drains it.
    async fn transmit<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        rx: &mut mux::Frames,
        burst: &mux::Burst,
    ) -> Result<(), CoreError> {
        let meter = self.target.metrics.clone();
        let write = burst.send(writer, |bytes| {
            if let Some(metrics) = &meter {
                metrics.add_forwarded(bytes);
            }
        });
        tokio::pin!(write);
        loop {
            tokio::select! {
                biased;
                result = &mut write => return Ok(result?),
                frame = rx.recv(), if !self.history.exhausted() => {
                    let Some(packet) = frame.transpose()? else {
                        return Ok(write.await?);
                    };
                    // Continue polling the original I/O deadline during
                    // target dialing, rate limiting and UDP sends.
                    let request = self.request(packet);
                    tokio::pin!(request);
                    tokio::select! {
                        result = &mut write => {
                            result?;
                            return request.await;
                        }
                        result = &mut request => result?,
                    }
                }
            }
        }
    }

    async fn request(&mut self, packet: Packet) -> Result<(), CoreError> {
        let Packet { op, id, payload } = packet;
        let (origin, payload) = if self.target.proxy && op == Op::Open {
            let (origin, data) = Origin::split_open(&payload)?;
            (Some(origin), data)
        } else {
            (None, payload.as_slice())
        };
        match op {
            Op::Open if id > self.high => {
                self.high = id;
                let result = timeout(mux::IO_LIMIT, self.open(id))
                    .await
                    .map_err(|_| CoreError::from(crate::TransportError::Timeout))
                    .and_then(|opened| opened);
                if self.history.exhausted() {
                    // The driver will close the entire stream at the next
                    // iteration. No port or client id is recycled in place.
                    tracing::warn!(
                        collisions = self.history.collisions(),
                        active = self.clients.len(),
                        id,
                        "UdpMux source port history exhausted; retiring stream"
                    );
                    return Ok(());
                }
                if let Err(error) = result {
                    tracing::warn!(%error,id,"UdpMux client open denied");
                    return self.close(id);
                }
            }
            Op::Close if id <= self.high => {
                self.clients.remove(&id);
                return Ok(());
            }
            Op::Data if id <= self.high => {}
            _ => return Err(denied("invalid UdpMux request or reused id")),
        }
        let Some(client) = self.clients.get_mut(&id) else {
            return Ok(());
        };
        if client.expires <= Instant::now() {
            return self.close(id);
        }
        let mut framed;
        let wire = if let Some(origin) = origin {
            let prefix =
                forward::proxy_prefix(Some(origin), FrameCmd::UdpMux, client.socket.peer_addr()?)?;
            if prefix.len() + payload.len() > MAX_UDP_DGRAM_LEN {
                return self.close(id);
            }
            framed = prefix.to_vec();
            framed.extend_from_slice(payload);
            framed.as_slice()
        } else {
            payload
        };
        if let Some(buckets) = &self.target.buckets {
            buckets.upload.acquire(wire.len()).await;
        }
        let result = match client.socket.try_send(wire) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                bounded(client.socket.send(wire)).await
            }
            result => result,
        };
        match result {
            Ok(n) if n == wire.len() => {
                client.expires = Instant::now() + self.idle;
                if let Some(metrics) = &self.target.metrics {
                    metrics.add_forwarded(payload.len() as u64);
                }
                Ok(())
            }
            result => {
                tracing::warn!(?result, id, "UdpMux target send failed");
                self.close(id)
            }
        }
    }

    // Balance the bounded reply burst with one turn for already buffered
    // requests. No look-ahead across an OPEN, a CLOSE or an active pacer.
    async fn requests(
        &mut self,
        rx: &mut mux::Frames,
        mut packet: Packet,
    ) -> Result<(), CoreError> {
        #[cfg(target_os = "linux")]
        if !rx.is_empty() && self.can_batch(&packet) {
            return self.batch_requests(rx, packet).await;
        }
        for index in 1..=mux::READ_AHEAD {
            let data = packet.op == Op::Data;
            self.request(packet).await?;
            if !data
                || index == mux::READ_AHEAD
                || !self.closing.is_empty()
                || self.history.exhausted()
                || self.target.buckets.is_some()
            {
                break;
            }
            let Ok(next) = rx.try_recv() else { break };
            packet = next?;
        }
        Ok(())
    }

    async fn reply<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        rx: &mut mux::Frames,
        id: u64,
        ready: io::Result<()>,
        buf: &mut [u8],
    ) -> Result<(), CoreError> {
        let Some(client) = self.clients.get_mut(&id) else {
            return Ok(());
        };
        if client.expires <= Instant::now() {
            return self.close(id);
        }
        let n = match ready.and_then(|()| client.socket.try_recv(buf)) {
            Ok(n) if n <= MAX_UDP_DGRAM_LEN => n,
            Ok(n) => {
                tracing::warn!(n, id, "oversized UdpMux reply dropped");
                return Ok(());
            }
            Err(error) if is_transient_udp_error(&error) => return Ok(()),
            Err(error) => {
                tracing::warn!(%error,id,"UdpMux target receive failed");
                return self.close(id);
            }
        };
        if let Some(buckets) = &self.target.buckets {
            buckets.download.acquire(n).await;
        }
        let mut burst = mux::Burst::default();
        burst.push(Op::Reply, id, &buf[..n])?;
        // Drain only this connected socket. Capping the burst ensures a
        // continuously readable client cannot occupy every receive turn.
        let mut failed = false;
        if self.target.buckets.is_none() {
            while burst.room() && client.expires > Instant::now() {
                match client.socket.try_recv(buf) {
                    Ok(size) if size <= MAX_UDP_DGRAM_LEN => {
                        burst.push(Op::Reply, id, &buf[..size])?;
                    }
                    Ok(size) => {
                        tracing::warn!(size, id, "oversized UdpMux reply dropped");
                        break;
                    }
                    Err(error) if is_transient_udp_error(&error) => break,
                    Err(error) => {
                        tracing::warn!(%error,id,"UdpMux target receive failed");
                        failed = true;
                        break;
                    }
                }
            }
        }
        self.transmit(writer, rx, &burst).await?;
        if failed && self.clients.contains_key(&id) {
            return self.close(id);
        }
        if let Some(client) = self.clients.get_mut(&id) {
            client.expires = Instant::now() + self.idle;
        }
        Ok(())
    }

    async fn drive<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        mut rx: mux::Frames,
    ) -> Result<(), CoreError> {
        let mut buf = vec![0; MAX_UDP_DGRAM_LEN + 1];
        let mut after = 0;
        let mut last = Instant::now();
        let mut timer = mux::IdleTimer::default();
        loop {
            if self.history.exhausted() {
                return Ok(());
            }
            if let Some(id) = self.closing.pop_front() {
                let mut burst = mux::Burst::default();
                burst.push(Op::Close, id, &[])?;
                self.transmit(w, &mut rx, &burst).await?;
                continue;
            }
            let alarm = timer.next(
                self.high,
                self.clients.iter().map(|(&id, c)| (c.expires, id, false)),
            );
            let deadline = alarm.map_or(last + self.idle, |a| a.at);
            tokio::select! {
                () = sleep_until(deadline) => {
                    let Some(alarm) = alarm else { return Ok(()); };
                    if let Some(id) = alarm.close { self.close(id)?; }
                }
                frame=rx.recv()=>{
                    let Some(packet)=frame.transpose()? else {return Ok(());};
                    self.requests(&mut rx, packet).await?;
                    if !self.clients.is_empty(){last=Instant::now();}
                }
                (id,result)=readable(&self.clients,after)=>{
                    after=id;
                    self.reply(w,&mut rx,id,result,&mut buf).await?;
                }
            }
        }
    }
}

#[cfg(test)]
mod duplex;
