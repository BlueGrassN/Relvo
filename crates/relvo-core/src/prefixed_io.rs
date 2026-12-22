use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time;

/// AsyncRead/AsyncWrite wrapper draining buffered prefix bytes before splice.
#[derive(Debug, Default)]
pub struct PrefixedIoModule;

/// Replays the unread prefix before reading from the inner stream.
#[derive(Debug)]
pub struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
    eof: bool,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn with_prefix(inner: S, prefix: Bytes) -> Self {
        Self {
            inner,
            prefix,
            eof: false,
        }
    }

    pub(crate) fn prefix_is_empty(&self) -> bool {
        self.prefix.is_empty()
    }

    pub(crate) fn prefix_slice(&self) -> &[u8] {
        &self.prefix
    }

    /// Whether inspection ended on a clean EOF (as opposed to a deadline or
    /// a full peek buffer), so callers can classify the buffered prefix.
    pub(crate) const fn prefix_eof(&self) -> bool {
        self.eof
    }

    /// Returns the unread prefix and the inner stream for a forwarding handoff.
    #[must_use]
    pub fn into_parts(self) -> (Bytes, S) {
        (self.prefix, self.inner)
    }
}

impl<S: AsyncRead + Unpin> PrefixedStream<S> {
    pub(crate) async fn inspect_prefix<T>(
        mut inner: S,
        max_bytes: usize,
        timeout: Option<Duration>,
        decision: impl Fn(&[u8]) -> Option<T>,
    ) -> io::Result<(Option<T>, Self)> {
        // Keep the prefix outside the read future so a deadline preserves the bytes read so far.
        let mut prefix = BytesMut::new();
        let read = read_prefix(&mut inner, &mut prefix, max_bytes, decision);
        let (decision, eof) = match timeout {
            Some(timeout) => time::timeout(timeout, read)
                .await
                .unwrap_or(Ok((None, false))),
            None => read.await,
        }?;
        Ok((
            decision,
            Self {
                prefix: prefix.freeze(),
                inner,
                eof,
            },
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.prefix.is_empty() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let len = this.prefix.len().min(buf.remaining());
        buf.put_slice(&this.prefix.split_to(len));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn read_prefix<S: AsyncRead + Unpin, T>(
    stream: &mut S,
    prefix: &mut BytesMut,
    max_bytes: usize,
    decision: impl Fn(&[u8]) -> Option<T>,
) -> io::Result<(Option<T>, bool)> {
    loop {
        let remaining = max_bytes - prefix.len();
        if remaining == 0 {
            return Ok((None, false));
        }
        if stream
            .read_buf(&mut (&mut *prefix).limit(remaining))
            .await?
            == 0
        {
            return Ok((None, true));
        }
        if let Some(decision) = decision(prefix) {
            return Ok((Some(decision), false));
        }
    }
}

pub(crate) struct Cursor<'a>(pub(crate) &'a [u8]);

impl<'a> Cursor<'a> {
    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let bytes = self.0.get(..len)?;
        self.0 = self.0.get(len..)?;
        Some(bytes)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    pub(crate) fn vector8(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(*self.take(1)?.first()?);
        self.take(len)
    }

    pub(crate) fn vector16(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

pub(crate) fn http_line(line: &[u8]) -> Option<&[u8]> {
    let line = line.strip_suffix(b"\r\n")?;
    line.iter()
        .all(|&byte| byte == b'\t' || !byte.is_ascii_control())
        .then_some(line)
}

pub(crate) fn http_field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut parts = http_line(line)?.splitn(2, |&byte| byte == b':');
    let name = parts.next()?;
    let value = parts.next()?;
    if name.is_empty()
        || !name
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
    {
        return None;
    }
    Some((name, value))
}

pub(crate) fn trim_http_ows(mut token: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = token {
        token = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = token {
        token = rest;
    }
    token
}
