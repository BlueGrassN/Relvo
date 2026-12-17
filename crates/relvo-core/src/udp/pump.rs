use std::io;

use bytes::Bytes;
use relvo_transport::frame::{FrameError, read_udp_dgram, write_udp_dgram};
use tokio::io::{self as async_io, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Pumps one established RV v1 UDP stream with bounded, independently driven
/// send and receive queues. A clean EOF closes just its direction.
pub async fn pump_udp_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    outbound: mpsc::Receiver<Bytes>,
    inbound: mpsc::Sender<Bytes>,
) -> Result<(), FrameError> {
    pump_with_progress(stream, outbound, inbound, |_| {}).await
}

/// Publish each complete outbound datagram immediately after its framed
/// write succeeds. A queued packet or a truncated frame is not deliverable.
pub(crate) async fn pump_with_progress<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    outbound: mpsc::Receiver<Bytes>,
    inbound: mpsc::Sender<Bytes>,
    on_written: impl FnMut(usize),
) -> Result<(), FrameError> {
    pump_with_pacing(
        stream,
        None,
        outbound,
        inbound,
        |packet| std::future::ready(Some(packet)),
        on_written,
    )
    .await
}

/// The first datagram was retained during admission. If it expired, do not
/// send subsequent data without another first-packet policy decision.
pub(crate) async fn pump_with_pacing<S, D, F>(
    stream: S,
    first: Option<D>,
    mut outbound: mpsc::Receiver<D>,
    inbound: mpsc::Sender<Bytes>,
    mut ready: impl FnMut(D) -> F,
    mut on_written: impl FnMut(usize),
) -> Result<(), FrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    D: AsRef<[u8]>,
    F: Future<Output = Option<D>>,
{
    let (mut read, mut write) = async_io::split(stream);
    let receive = async move {
        let mut payload = Vec::new();
        loop {
            let permit = inbound
                .reserve()
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            if read_udp_dgram(&mut read, &mut payload).await?.is_none() {
                break;
            }
            permit.send(Bytes::copy_from_slice(&payload));
        }
        Ok::<(), FrameError>(())
    };
    let send = async move {
        let mut initial = first;
        let mut dirty = false;
        loop {
            let next = async {
                if let Some(packet) = initial.take() {
                    return ready(packet).await.map(Some).ok_or(io::ErrorKind::TimedOut);
                }
                while let Some(packet) = outbound.recv().await {
                    if let Some(accepted) = ready(packet).await {
                        return Ok(Some(accepted));
                    }
                }
                Ok(None)
            };
            tokio::pin!(next);
            // Flush when the queue or the pacer actually blocks. A pinned
            // wait retains the same packet and debit across that flush.
            let packet = tokio::select! {
                biased;
                result = &mut next => result,
                result = write.flush(), if dirty => {
                    result?;
                    dirty = false;
                    next.await
                }
            }
            .map_err(io::Error::from)?;
            let Some(packet) = packet else {
                break;
            };
            write_udp_dgram(&mut write, packet.as_ref()).await?;
            on_written(packet.as_ref().len());
            dirty = true;
        }
        if dirty {
            write.flush().await?;
        }
        write.shutdown().await?;
        Ok::<(), FrameError>(())
    };
    tokio::try_join!(receive, send)?;
    Ok(())
}
