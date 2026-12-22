//! One stream per static listener or assigned channel. Identifiers are local
//! to one authenticated stream and never move to a new transport session.
mod backlog;
mod lanes;
use super::{
    Association, Handler,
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
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until};
use tokio_util::sync::CancellationToken;

struct Client {
    peer: Association,
    expires: Instant,
    guard: Box<dyn ConnPermit>,
    termination: Option<CancellationToken>,
    quota: Arc<Quota>,
    queue: VecDeque<Queued>,
    _gauge: Option<UdpSessionGauge>,
    _binding: Option<Arc<lanes::Binding>>,
}

impl Client {
    fn revoked(&self) -> bool {
        self.termination
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    }
}

struct Ingress<'a> {
    handler: &'a Handler,
    stop: &'a CancellationToken,
    socket: &'a UdpSocket,
    local: SocketAddr,
    idle: Duration,
    capacity: usize,
    by_addr: HashMap<Association, u64>,
    clients: HashMap<u64, Client>,
    high: u64,
    sent: u64,
    awaiting_ready: bool,
    runnable: VecDeque<u64>,
    usage: Arc<Counter>,
    losses: Losses,
    input: Option<tokio::sync::mpsc::Receiver<lanes::Routed>>,
}

pub(in crate::dispatcher) async fn serve_mux(
    socket: Arc<UdpSocket>,
    mut published: watch::Receiver<Arc<Handler>>,
    stop: CancellationToken,
    hard_stop: CancellationToken,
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
        if let Some(plan) = handler.tcp.selector.datagram_plan() {
            let lanes =
                lanes::Listener::new(socket.clone(), local, capacity, default_idle, stop.clone());
            if !lanes
                .serve(&mut published, &hard_stop, plan, &mut buf)
                .await
            {
                return;
            }
            continue;
        }
        let mut ingress = Ingress::new(&handler, &stop, &socket, local, default_idle, capacity);
        let drain = async {
            tokio::select! {
                () = stop.cancelled() => {},
                changed = published.changed() => {
                    if changed.is_ok() { return; }
                }
            }
            sleep(crate::udp::DEFAULT_UDP_DRAIN_TIMEOUT).await;
        };
        let retired = async {
            tokio::select! {
                () = hard_stop.cancelled() => {},
                () = drain => {}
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

impl<'a> Ingress<'a> {
    fn new(
        handler: &'a Handler,
        stop: &'a CancellationToken,
        socket: &'a UdpSocket,
        local: SocketAddr,
        default_idle: Duration,
        capacity: usize,
    ) -> Self {
        Self {
            handler,
            stop,
            socket,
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
            input: None,
        }
    }

    async fn run(
        &mut self,
        buf: &mut [u8],
        retire: impl Future<Output = ()>,
    ) -> Result<(), CoreError> {
        tokio::pin!(retire);
        let stop = self.stop;
        let start = async {
            let route = loop {
                let data = lanes::receive(self.socket, &mut self.input, buf).await?;
                if let Some(route) = self.enqueue(data, buf).await {
                    break route;
                }
            };
            let target = route
                .target
                .as_ref()
                .ok_or(CoreError::RouteNotFound(route.rule_id))?;
            let dial =
                self.handler
                    .tcp
                    .open_udp_mux(&route, target, self.handler.udp_proxy.send_v2);
            self.buffering(buf, dial).await?
        };
        let (mut stream, _session) = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(()),
            () = &mut retire => return Ok(()),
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

    // Keep per-datagram authorization and expiration checks. Only an active
    // limiter needs a pending future. Otherwise consume a bounded number of
    // already decoded frames in order, without a second select per frame.
    async fn replies<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        buf: &mut [u8],
        frames: &mut mux::Frames,
        mut packet: Packet,
    ) -> Result<Option<impl Future<Output = (Packet, bool)> + use<W>>, CoreError> {
        let buckets = self.handler.tcp.config.rate_buckets();
        for index in 1..=mux::READ_AHEAD {
            let id = packet.id;
            if id > self.sent || !matches!(packet.op, Op::Reply | Op::Close) {
                return Err(
                    io::Error::new(io::ErrorKind::InvalidData, "invalid UdpMux reply").into(),
                );
            }
            if packet.op == Op::Close {
                self.remove(id);
                break;
            }
            let Some(client) = self.clients.get(&id) else {
                break;
            };
            if let Some(buckets) = &buckets
                && !buckets.download.is_unlimited()
            {
                let expires = client.expires;
                let stop = client.termination.clone();
                let buckets = buckets.clone();
                return Ok(Some(async move {
                    let ready = tokio::select! {
                        biased;
                        () = crate::traits::terminated(stop.as_ref()) => false,
                        result = tokio::time::timeout_at(expires, buckets.download.acquire(packet.payload.len())) => result.is_ok(),
                    };
                    (packet, ready)
                }));
            }
            self.reply(writer, packet, buf).await?;
            if index == mux::READ_AHEAD {
                break;
            }
            let Ok(next) = frames.try_recv() else { break };
            packet = next?;
        }
        Ok(None)
    }

    async fn reply<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        packet: Packet,
        buf: &mut [u8],
    ) -> Result<(), CoreError> {
        let Packet { id, payload, .. } = packet;
        let Some(client) = self.clients.get(&id) else {
            return Ok(());
        };
        if client.expires <= Instant::now() || client.revoked() {
            self.remove(id);
            self.buffering(buf, mux::send(w, Op::Close, id, &[]))
                .await??;
            return Ok(());
        }
        let cfg = &self.handler.tcp.config;
        let peer = client.peer.transport;
        let stop = client.termination.clone();
        let socket = self.socket;
        let delivery = mux::bounded(async {
            tokio::select! {
                biased;
                () = crate::traits::terminated(stop.as_ref()) => Err(io::ErrorKind::Interrupted.into()),
                result = socket.send_to(&payload, peer) => result,
            }
        });
        let result = if stop.is_none() {
            match socket.try_send_to(&payload, peer) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.buffering(buf, delivery).await?
                }
                result => result,
            }
        } else {
            self.buffering(buf, delivery).await?
        };
        match result {
            Ok(n) if n == payload.len() => {
                if let Some(client) = self.clients.get_mut(&id) {
                    client.guard.on_datagram();
                    client.expires = Instant::now() + self.idle;
                }
                if let Some(metrics) = &cfg.metrics {
                    metrics.record_payload(0, n as u64, n as u64);
                }
            }
            result => {
                tracing::warn!(?result, "UdpMux client delivery failed");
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
        let mut timer = mux::IdleTimer::default();
        let mut uploads = 0;
        let mut received = false;
        // At most one wait per direction. Preserve frame order and the
        // original queue reservation while polling the two buckets separately.
        let mut outgoing = std::pin::pin!(None);
        let mut incoming = std::pin::pin!(None);
        loop {
            if outgoing.is_none() {
                outgoing.set(self.pending_upload());
            }
            if self.stop.is_cancelled() && self.clients.is_empty() {
                return Ok(());
            }
            let alarm = timer.next(
                self.high,
                self.clients.iter().map(|(&id, c)| {
                    let at = if c.revoked() {
                        Instant::now()
                    } else {
                        c.expires
                    };
                    (at, id, c.termination.is_some())
                }),
            );
            let deadline = if let Some(alarm) = alarm {
                empty_until = None;
                alarm.at
            } else {
                // Stale replies cannot keep an empty generation alive.
                *empty_until.get_or_insert_with(|| Instant::now() + self.idle)
            };
            tokio::select! {
                () = sleep(Duration::from_millis(100)), if alarm.is_some_and(|a| a.revocable) => {},
                () = sleep_until(deadline) => {
                    let Some(alarm) = alarm else { return Ok(()); };
                    let Some(id) = alarm.close else { continue };
                    self.remove(id);
                    if id <= self.sent {
                        self.buffering(buf, mux::send(w, Op::Close, id, &[])).await??;
                    }
                }
                frame = rx.recv(), if incoming.is_none() => {
                    let Some(packet) = frame.transpose()? else { return Ok(()); };
                    received = true;
                    incoming.set(self.replies(w, buf, &mut rx, packet).await?);
                }
                (packet, ready) = allowance(incoming.as_mut()) => {
                    incoming.set(None);
                    if ready {
                        self.reply(w,packet,buf).await?;
                    } else {
                        self.losses.note(self.handler, "UdpMux reply expired waiting for rate allowance");
                    }
                }
                packet = allowance(outgoing.as_mut()) => {
                    outgoing.set(None);
                    uploads += self.upload(w, buf, packet).await?;
                    // Let the reader refill its bounded queue during duplex
                    // traffic without forcing uploads alone to yield.
                    if uploads >= mux::READ_AHEAD {
                        uploads = 0;
                        if received {
                            received = false;
                            tokio::task::yield_now().await;
                        }
                    }
                }
                incoming = lanes::receive(self.socket, &mut self.input,buf) => {
                    self.receive_ready(incoming?,buf).await?;
                }
            }
        }
    }
}

async fn allowance<F: Future>(slot: Pin<&mut Option<F>>) -> F::Output {
    match slot.as_pin_mut() {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

async fn receive(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    loop {
        match socket.recv_from(buf).await {
            Ok((len, _)) if len > MAX_UDP_DGRAM_LEN => {
                tracing::warn!(len, "oversized UdpMux datagram");
            }
            Err(error) if is_transient_udp_error(&error) => {}
            other => return other,
        }
    }
}
