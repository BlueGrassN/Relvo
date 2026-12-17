//! Root-scoped HTTP-01 listener limits. Axum owns the HTTP parser; each
//! accepted connection has global/per-source admission and a total lifetime.
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;

const MAX_CONNECTIONS: usize = 64;
const PER_SOURCE: usize = 8;
const CONNECTION_LIMIT: Duration = Duration::from_secs(10);

pub(super) struct ChallengeListener {
    listener: TcpListener,
    quota: Arc<Semaphore>,
    per_source: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl ChallengeListener {
    pub(super) fn new(listener: TcpListener) -> Self {
        Self {
            listener,
            quota: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            per_source: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl axum::serve::Listener for ChallengeListener {
    type Addr = SocketAddr;
    type Io = ChallengeConnection;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok(permit) = self.quota.clone().acquire_owned().await else {
                return std::future::pending().await;
            };
            let (stream, addr) = axum::serve::Listener::accept(&mut self.listener).await;
            let Some(peer) = PeerPermit::acquire(&self.per_source, addr.ip()) else {
                continue;
            };
            if let Err(err) = stream.set_nodelay(true) {
                tracing::debug!(%err, "could not configure HTTP-01 socket");
            }
            return (
                ChallengeConnection {
                    stream,
                    deadline: Box::pin(tokio::time::sleep(CONNECTION_LIMIT)),
                    _permit: permit,
                    _peer: peer,
                },
                addr,
            );
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

// At most as many hash-map entries as global permits; the last released
// connection erases its principal instead of accumulating address history.
struct PeerPermit {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    address: IpAddr,
}

impl PeerPermit {
    fn acquire(counts: &Arc<Mutex<HashMap<IpAddr, usize>>>, address: IpAddr) -> Option<Self> {
        let address = address.to_canonical();
        {
            let mut active = counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let count = active.entry(address).or_default();
            if *count >= PER_SOURCE {
                return None;
            }
            *count += 1;
        }
        Some(Self {
            counts: counts.clone(),
            address,
        })
    }
}

impl Drop for PeerPermit {
    fn drop(&mut self) {
        let mut active = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let std::collections::hash_map::Entry::Occupied(mut count) = active.entry(self.address) {
            if *count.get() > 1 {
                *count.get_mut() -= 1;
            } else {
                count.remove();
            }
        }
    }
}

pub(super) struct ChallengeConnection {
    stream: TcpStream,
    deadline: Pin<Box<Sleep>>,
    _peer: PeerPermit,
    _permit: OwnedSemaphorePermit,
}

impl ChallengeConnection {
    fn check_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP-01 connection exceeded its lifetime",
            ))
        } else {
            Ok(())
        }
    }
}

impl AsyncRead for ChallengeConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChallengeConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_source_quota_counts_mapped_addresses_and_releases_on_drop() {
        let counts = Arc::new(Mutex::new(HashMap::new()));
        let source: IpAddr = "192.0.2.10".parse().expect("fixture");
        let alias: IpAddr = "::ffff:192.0.2.10".parse().expect("fixture");
        let retained: Vec<_> = (0..PER_SOURCE)
            .map(|_| PeerPermit::acquire(&counts, source).expect("slot"))
            .collect();
        assert!(PeerPermit::acquire(&counts, alias).is_none());
        drop(retained);
        assert_eq!(counts.lock().expect("counts").len(), 0);
        assert!(PeerPermit::acquire(&counts, alias).is_some());
    }
}
