//! Shared `UdpMux` limits and framed I/O. The independent reader owns each
//! partial frame across select turns. A slow consumer fills a bounded queue
//! and then stops transport reads, even for zero-length datagrams.
use std::{future::Future, io, time::Duration};

use crate::CoreError;
use relvo_transport::frame::udp_mux::{self, Op, Packet};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::timeout;

pub(crate) const MAX_CLIENTS: usize = 128;
pub(crate) const IO_LIMIT: Duration = Duration::from_secs(10);
pub(crate) type Frames = mpsc::Receiver<io::Result<Packet>>;

pub(crate) async fn bounded<T>(op: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(IO_LIMIT, op)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

pub(crate) async fn send<W: AsyncWrite + Unpin>(
    out: &mut W,
    op: Op,
    id: u64,
    payload: &[u8],
) -> io::Result<()> {
    bounded(udp_mux::write(out, op, id, payload)).await
}

pub(crate) async fn with_reader<R, F>(
    mut reader: R,
    drive: impl FnOnce(Frames) -> F,
) -> Result<(), CoreError>
where
    R: AsyncRead + Unpin,
    F: Future<Output = Result<(), CoreError>>,
{
    let (tx, rx) = mpsc::channel(8);
    let feed = async move {
        while let Ok(slot) = tx.reserve().await {
            match udp_mux::read(&mut reader).await {
                Ok(Some(packet)) => slot.send(Ok(packet)),
                Ok(None) => break,
                Err(error) => {
                    slot.send(Err(error));
                    break;
                }
            }
        }
    };
    let drive = drive(rx);
    tokio::pin!(drive);
    tokio::select! {
        result = &mut drive => result,
        () = feed => drive.await,
    }
}
