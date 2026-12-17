//! Structured, bounded TLS admission in front of axum. Only established
//! TLS streams escape; shutdown drops the entire pending queue.

use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;

use axum::serve::Listener;
use futures_util::{FutureExt as _, StreamExt as _, future::BoxFuture, stream::FuturesUnordered};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use super::{TLS_HANDSHAKE_TIMEOUT, tls_state::TlsSource};

const MAX_HANDSHAKES: usize = 128;
const MAX_PER_SOURCE: usize = 16;

type Encrypted = TlsStream<TcpStream>;
type Pending = BoxFuture<'static, (SocketAddr, Option<Encrypted>)>;

pub(super) struct TlsListener {
    inner: TcpListener,
    tls: TlsSource,
    pending: FuturesUnordered<Pending>,
    sources: SourceCounts,
}

impl TlsListener {
    pub(super) fn new(inner: TcpListener, tls: TlsSource) -> Self {
        Self {
            inner,
            tls,
            pending: FuturesUnordered::new(),
            sources: SourceCounts::default(),
        }
    }

    fn enqueue(&mut self, stream: TcpStream, peer: SocketAddr) {
        // Start the cumulative bound at socket admission, not when the
        // first handshake packet arrives or when the future next gets polled.
        let deadline = Instant::now() + TLS_HANDSHAKE_TIMEOUT;
        let Some((config, expiry)) = self.tls.for_handshake(chrono::Utc::now().timestamp()) else {
            tracing::debug!(%peer, "no currently valid TLS certificate");
            return;
        };
        if !self.sources.reserve(peer.ip()) {
            tracing::debug!(%peer, "TLS handshake source quota reached");
            return;
        }
        if let Err(err) = stream.set_nodelay(true) {
            tracing::debug!(%err, "could not configure TLS socket");
        }
        // Hold the exact active generation including its session cache. A
        // renewal changes only new admissions, not this socket's certificate.
        let acceptor = TlsAcceptor::from(config);
        self.pending.push(Box::pin(async move {
            let handshake =
                AssertUnwindSafe(async move { acceptor.accept(stream).await }).catch_unwind();
            let tls = match timeout_at(deadline, handshake).await {
                Ok(Ok(Ok(tls))) => Some(tls),
                Ok(Ok(Err(err))) => {
                    tracing::debug!(kind = ?err.kind(), %peer, "TLS handshake failed");
                    None
                }
                Ok(Err(_)) => {
                    tracing::error!(%peer, "isolated panic in TLS handshake");
                    None
                }
                Err(_) => {
                    tracing::debug!(%peer, "TLS handshake deadline elapsed");
                    None
                }
            };
            // Both checks apply even to resumed sessions. An in-flight
            // handshake may never reach the HTTP service with an expired leaf.
            let valid = within_admission_window(
                deadline,
                expiry,
                Instant::now(),
                chrono::Utc::now().timestamp(),
            );
            let tls = if valid { tls } else { None };
            (peer, tls)
        }));
    }
}

impl Listener for TlsListener {
    type Io = Encrypted;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                biased;
                completed = self.pending.next(), if !self.pending.is_empty() => {
                    if let Some((peer, tls)) = completed {
                        // Release before any new accept, not when the
                        // established HTTP connection eventually closes.
                        self.sources.release(peer.ip());
                        if let Some(tls) = tls { return (tls, peer); }
                    }
                }
                (stream, peer) = Listener::accept(&mut self.inner), if self.pending.len() < MAX_HANDSHAKES => {
                    self.enqueue(stream, peer);
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

fn within_admission_window(
    deadline: Instant,
    expiry: Option<i64>,
    now: Instant,
    unix: i64,
) -> bool {
    now < deadline && expiry.is_none_or(|end| unix < end)
}

/// The queue is the only owner. No lock or per-attempt task to leak; the
/// last completed attempt evicts its IP key, including failures/timeouts.
#[derive(Default)]
struct SourceCounts(HashMap<IpAddr, usize>);

impl SourceCounts {
    fn reserve(&mut self, ip: IpAddr) -> bool {
        let count = self.0.entry(ip.to_canonical()).or_default();
        if *count >= MAX_PER_SOURCE {
            return false;
        }
        *count += 1;
        true
    }

    fn release(&mut self, ip: IpAddr) {
        if let Entry::Occupied(mut count) = self.0.entry(ip.to_canonical()) {
            if *count.get() == 1 {
                count.remove();
            } else {
                *count.get_mut() -= 1;
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/common/tls_listener.rs"]
mod tests;
