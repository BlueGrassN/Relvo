//! One `UdpMux` stream per listener generation. No identifier or route is
//! carried across handshake failure, publication, idle expiry, or retirement.
mod backlog;
use super::{
    Handler,
    queue::{Counter, Losses, MAX_WAIT, Queued, Quota},
    record,
};
use crate::metrics::UdpSessionGauge;
use crate::udp::{
    is_transient_udp_error,
    mux::{self, MAX_CLIENTS},
};
use crate::{ConnPermit, CoreError};
use relvo_transport::frame::{
    MAX_UDP_DGRAM_LEN,
    udp_mux::{Op, Packet},
};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until};
use tokio_util::sync::CancellationToken;

struct Client {
    peer: SocketAddr,
    expires: Instant,
    _guard: Box<dyn ConnPermit>,
    quota: Arc<Quota>,
    queue: VecDeque<Queued>,
    _gauge: Option<UdpSessionGauge>,
}

struct Ingress<'a> {
    handler: &'a Handler,
    socket: &'a UdpSocket,
    local: SocketAddr,
    idle: Duration,
    capacity: usize,
    by_addr: HashMap<SocketAddr, u64>,
    clients: HashMap<u64, Client>,
    high: u64,
    sent: u64,
    awaiting_ready: bool,
    runnable: VecDeque<u64>,
    usage: Arc<Counter>,
    losses: Losses,
}

pub(in crate::dispatcher) async fn serve_mux(
    socket: Arc<UdpSocket>,
    mut published: watch::Receiver<Arc<Handler>>,
    stop: CancellationToken,
    default_idle: Duration,
    capacity: usize,
) {
    let local = match socket.local_addr() {
        Ok(addr) => addr,
        Err(error) => {
            tracing::warn!(%error, "UdpMux listener address unavailable");
            return;
        }
    };
    let mut buf = vec![0; 65_535];
    loop {
        let handler = published.borrow_and_update().clone();
        let mut ingress = Ingress {
            handler: &handler,
            socket: &socket,
            local,
            idle: handler.udp_idle_override.unwrap_or(default_idle),
            capacity: capacity.min(MAX_CLIENTS),
            by_addr: HashMap::new(),
            clients: HashMap::new(),
            high: 0,
            sent: 0,
            awaiting_ready: true,
            runnable: VecDeque::new(),
            usage: Arc::default(),
            losses: Losses::default(),
        };
        let retired = async {
            tokio::select! {
                () = stop.cancelled() => {},
                changed = published.changed() => {
                    if changed.is_err() { tracing::debug!(%local, "UdpMux publication closed"); }
                }
            }
        };
        let result = ingress.run(&mut buf, retired).await;
        let dropped: usize = ingress
            .clients
            .values()
            .map(|client| client.queue.len())
            .sum();
        if dropped != 0 {
            tracing::warn!(dropped, %local, "UdpMux generation retired with queued datagrams");
        }
        drop(ingress);
        if let Err(error) = result {
            tracing::warn!(%error, %local, "UdpMux path failed, no fallback");
            record(&handler.log, "UdpMux path failed");
            tokio::select! {
                () = stop.cancelled() => return,
                () = sleep(Duration::from_millis(100)) => {}
            }
        }
        if stop.is_cancelled() || published.has_changed().is_err() {
            return;
        }
    }
}

impl Ingress<'_> {
    async fn run(
        &mut self,
        buf: &mut [u8],
        retire: impl Future<Output = ()>,
    ) -> Result<(), CoreError> {
        tokio::pin!(retire);
        let start = async {
            let route = loop {
                let (len, peer) = receive(self.socket, buf).await?;
                if let Some(route) = self.stage(peer, &buf[..len]).await {
                    break route;
                }
            };
            let target = route
                .target
                .as_ref()
                .ok_or(CoreError::RouteNotFound(route.rule_id))?;
            let dial = self.handler.tcp.open_udp_mux(&route, target);
            self.buffering(buf, dial).await?
        };
        let (mut stream, _session) = tokio::select! {
            biased;
            ()=&mut retire=>return Ok(()),
            result=start=>result?,
        };
        self.awaiting_ready = false;
        // Each pending OPEN could wait for the handshake. Once READY, cap
        // queueing and pacing together without extending the original deadline.
        let deadline = Instant::now() + MAX_WAIT;
        for client in self.clients.values_mut() {
            if let Some(first) = client.queue.front_mut() {
                first.deadline = first.deadline.min(deadline);
            }
        }
        let forward = async {
            let (reader, mut writer) = tokio::io::split(&mut stream);
            mux::with_reader(reader, |rx| self.drive(&mut writer, rx, buf)).await
        };
        tokio::select! {
            biased;
            () = &mut retire => {},
            result = forward => result?,
        }
        // TLS close_notify and the WSS FIN are mandatory even on publication
        // replacement. An unresponsive peer cannot hold up listener retirement.
        tokio::time::timeout(Duration::from_secs(2), async {
            stream.shutdown().await?;
            // All ids have retired. Drain only a bounded tail while waiting
            // for the peer's FIN, without delivering or re-billing late data.
            let mut tail = tokio::io::AsyncReadExt::take(stream, 65536 * 9);
            tokio::io::copy(&mut tail, &mut tokio::io::sink()).await?;
            if tail.limit() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "excess UdpMux tail",
                ));
            }
            Ok(())
        })
        .await
        .map_err(|_| crate::TransportError::Timeout)??;
        Ok(())
    }

    async fn reply<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        packet: Packet,
        buf: &mut [u8],
    ) -> Result<(), CoreError> {
        let Packet { op, id, payload } = packet;
        if id > self.sent || !matches!(op, Op::Reply | Op::Close) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid UdpMux reply").into());
        }
        if op == Op::Close {
            self.remove(id);
            return Ok(());
        }
        let Some(client) = self.clients.get(&id) else {
            return Ok(());
        };
        let (peer, expires) = (client.peer, client.expires);
        let cfg = &self.handler.tcp.config;
        if let Some(buckets) = cfg.rate_buckets() {
            let debit = tokio::time::timeout_at(expires, buckets.download.acquire(payload.len()));
            if self.buffering(buf, debit).await?.is_err() {
                self.losses.note(
                    self.handler,
                    "UdpMux reply expired waiting for rate allowance",
                );
            }
        }
        if expires <= Instant::now() {
            self.remove(id);
            self.buffering(buf, mux::send(w, Op::Close, id, &[]))
                .await??;
            return Ok(());
        }
        let delivery = mux::bounded(self.socket.send_to(&payload, peer));
        match self.buffering(buf, delivery).await? {
            Ok(n) if n == payload.len() => {
                if let Some(client) = self.clients.get_mut(&id) {
                    client.expires = Instant::now() + self.idle;
                }
                if let Some(metrics) = &cfg.metrics {
                    metrics.raw_out.add(n as u64);
                    metrics.add_forwarded(n as u64);
                }
            }
            result => {
                tracing::warn!(?result, %peer, "UdpMux client delivery failed");
                self.remove(id);
                self.buffering(buf, mux::send(w, Op::Close, id, &[]))
                    .await??;
            }
        }
        Ok(())
    }

    async fn drive<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        mut rx: mux::Frames,
        buf: &mut [u8],
    ) -> Result<(), CoreError> {
        let mut empty_until = None;
        loop {
            let expiry = self.clients.iter().map(|(&id, c)| (c.expires, id)).min();
            let (deadline, id) = if let Some(expiry) = expiry {
                empty_until = None;
                expiry
            } else {
                // Stale replies cannot keep an empty generation alive.
                (
                    *empty_until.get_or_insert_with(|| Instant::now() + self.idle),
                    0,
                )
            };
            tokio::select! {
                () = sleep_until(deadline) => {
                    if id == 0 { return Ok(()); }
                    self.remove(id);
                    if id <= self.sent {
                        self.buffering(buf, mux::send(w, Op::Close, id, &[])).await??;
                    }
                }
                frame = rx.recv() => {
                    let Some(packet) = frame.transpose()? else { return Ok(()); };
                    self.reply(w,packet,buf).await?;
                }
                () = std::future::ready(()), if !self.runnable.is_empty() => {
                    self.upload(w, buf).await?;
                }
                incoming = receive(self.socket, buf) => {
                    let (len, peer) = incoming?;
                    drop(self.stage(peer, &buf[..len]).await);
                }
            }
        }
    }
}

async fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    loop {
        match socket.recv_from(buf).await {
            Ok((len, peer)) if len > MAX_UDP_DGRAM_LEN => {
                tracing::warn!(%peer,len,"oversized UdpMux datagram");
            }
            Err(error) if is_transient_udp_error(&error) => {}
            other => return other,
        }
    }
}
