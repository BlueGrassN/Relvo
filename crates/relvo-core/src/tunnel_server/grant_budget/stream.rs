//! Debit shared payload and rate credit at the actual write edge. A pending
//! socket must never tie up a grant's last bytes or spend another flow's turn.
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Lease;

const CREDIT_PER_BYTE: u128 = 1_000_000_000;

pub(super) struct Ledger {
    pub(super) available: Range<u64>,
    credit: u128,
    updated: Instant,
}

impl Ledger {
    pub(super) fn new(max: u64) -> Self {
        Self {
            available: 0..max,
            credit: u128::MAX,
            updated: Instant::now(),
        }
    }

    // At most 10 ms of burst credit, rounded up to one whole payload byte.
    // Fractional credits allow even a single byte per second to be enforced.
    fn allowance(&mut self, rate: u64, requested: usize) -> Result<usize, Duration> {
        let now = Instant::now();
        let accrued = now
            .duration_since(self.updated)
            .as_nanos()
            .saturating_mul(u128::from(rate));
        self.updated = now;
        let burst = u128::from(rate.div_ceil(100)) * CREDIT_PER_BYTE;
        self.credit = self.credit.saturating_add(accrued).min(burst);
        let remaining = self.available.end - self.available.start;
        let wanted = (requested as u128).min(u128::from(remaining));
        let allowance = wanted.min(self.credit / CREDIT_PER_BYTE);
        if allowance != 0 {
            return Ok(usize::try_from(allowance).unwrap_or(requested));
        }
        let target = burst.min(wanted * CREDIT_PER_BYTE);
        let nanos = (target - self.credit).div_ceil(u128::from(rate));
        Err(Duration::from_nanos(
            u64::try_from(nanos).unwrap_or(u64::MAX),
        ))
    }
}

type Wait<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

pub(in crate::tunnel_server) struct Metered<'a, S: ?Sized> {
    inner: &'a mut S,
    lease: &'a Lease,
    wait: Option<Wait<'a>>,
}

impl Lease {
    pub(in crate::tunnel_server) fn meter<'a, S: ?Sized>(
        &'a self,
        inner: &'a mut S,
    ) -> Metered<'a, S> {
        Metered {
            inner,
            lease: self,
            wait: None,
        }
    }
}

impl<S: AsyncRead + Unpin + ?Sized> AsyncRead for Metered<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin + ?Sized> AsyncWrite for Metered<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let budget = &this.lease.budget;
        loop {
            if let Some(wait) = &mut this.wait {
                // Drain previously accepted TLS/WS payload before a long wait
                // or a quota denial, including when the reader stays ready.
                ready!(Pin::new(&mut *this.inner).poll_flush(cx))?;
                ready!(wait.as_mut().poll(cx))?;
                this.wait = None;
            }
            let mut ledger = budget.ledger()?;
            if this.lease.time_left(*budget.expiry.borrow()).is_none() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer grant lease expired",
                )));
            }
            if ledger.available.is_empty() {
                this.wait = Some(Box::pin(this.lease.reserve()));
                continue;
            }
            match ledger.allowance(budget.rate_bps, buf.len()) {
                Ok(limit) => {
                    // This lock protects a single synchronous poll. No lock
                    // survives Pending, disk I/O, a timer or an await point.
                    let sent = ready!(Pin::new(&mut *this.inner).poll_write(cx, &buf[..limit]))?;
                    ledger.available.start += sent as u64;
                    ledger.credit -= sent as u128 * CREDIT_PER_BYTE;
                    return Poll::Ready(Ok(sent));
                }
                Err(delay) => {
                    this.wait = Some(Box::pin(async move {
                        tokio::time::sleep(delay).await;
                        Ok(())
                    }));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}
