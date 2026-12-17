//! A connected UDP socket for each live id. The event loop only polls
//! readiness in select, retaining a single reply buffer across all clients.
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
    udp_mux::{self, Op, Packet},
};
use std::collections::BTreeMap;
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

    async fn close<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        id: u64,
    ) -> Result<(), CoreError> {
        self.clients.remove(&id);
        mux::send(writer, Op::Close, id, &[]).await?;
        Ok(())
    }

    async fn request<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        packet: Packet,
    ) -> Result<(), CoreError> {
        let Packet { op, id, payload } = packet;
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
                    return self.close(writer, id).await;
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
            return self.close(writer, id).await;
        }
        if let Some(buckets) = &self.target.buckets {
            buckets.upload.acquire(payload.len()).await;
        }
        match bounded(client.socket.send(&payload)).await {
            Ok(n) if n == payload.len() => {
                client.expires = Instant::now() + self.idle;
                if let Some(metrics) = &self.target.metrics {
                    metrics.add_forwarded(n as u64);
                }
                Ok(())
            }
            result => {
                tracing::warn!(?result, id, "UdpMux target send failed");
                self.close(writer, id).await
            }
        }
    }

    async fn reply<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        id: u64,
        ready: io::Result<()>,
        buf: &mut [u8],
    ) -> Result<(), CoreError> {
        let Some(client) = self.clients.get_mut(&id) else {
            return Ok(());
        };
        if client.expires <= Instant::now() {
            return self.close(writer, id).await;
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
                return self.close(writer, id).await;
            }
        };
        if let Some(buckets) = &self.target.buckets {
            buckets.download.acquire(n).await;
        }
        mux::send(writer, Op::Reply, id, &buf[..n]).await?;
        if let Some(metrics) = &self.target.metrics {
            metrics.add_forwarded(n as u64);
        }
        client.expires = Instant::now() + self.idle;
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
        loop {
            if self.history.exhausted() {
                return Ok(());
            }
            let (deadline, id) = self
                .clients
                .iter()
                .map(|(&id, c)| (c.expires, id))
                .min()
                .unwrap_or((last + self.idle, 0));
            tokio::select! {
                () = sleep_until(deadline) => {
                    if id==0 {return Ok(());}
                    self.close(w,id).await?;
                }
                frame=rx.recv()=>{
                    let Some(packet)=frame.transpose()? else {return Ok(());};
                    self.request(w,packet).await?;
                    if !self.clients.is_empty(){last=Instant::now();}
                }
                (id,result)=readable(&self.clients,after)=>{
                    after=id;
                    self.reply(w,id,result,&mut buf).await?;
                }
            }
        }
    }
}
