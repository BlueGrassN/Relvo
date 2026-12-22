//! Shared `UdpMux` limits and framed I/O. The independent reader owns each
//! partial frame across select turns. A slow consumer fills a bounded queue
//! and then stops transport reads, even for zero-length datagrams.
mod timer;

use std::{cell::Cell, future::Future, io, time::Duration};
pub(crate) use timer::IdleTimer;

use crate::CoreError;
use relvo_transport::frame::udp_mux::{self, Op, Packet};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

pub(crate) const MAX_CLIENTS: usize = 128;
pub(crate) const READ_AHEAD: usize = 8;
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

const WIRE_TARGET: usize = 12 * 1024;
thread_local! {
    // At most one idle small writer buffer per worker. No per-client
    // allocation and no lock between concurrent or migrated tasks.
    static WIRE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// Coalesce only ready datagrams on the same authenticated stream. Never
/// sleep to fill a burst. One final legal datagram may exceed the byte target.
pub(crate) struct Burst {
    wire: Vec<u8>,
    pub(crate) frames: usize,
    // Cumulative wire and payload lengths. A short stream write can finish
    // an earlier datagram even if the following frame is never completed.
    ends: [(usize, u64); READ_AHEAD],
}

impl Default for Burst {
    fn default() -> Self {
        Self {
            wire: WIRE.take(),
            frames: 0,
            ends: [(0, 0); READ_AHEAD],
        }
    }
}

impl Drop for Burst {
    fn drop(&mut self) {
        if self.wire.capacity() <= WIRE_TARGET {
            self.wire.clear();
            let _ = WIRE.try_with(|slot| {
                let previous = slot.take();
                slot.set(if previous.capacity() > self.wire.capacity() {
                    previous
                } else {
                    std::mem::take(&mut self.wire)
                });
            });
        }
    }
}

impl Burst {
    pub(crate) fn room(&self) -> bool {
        self.frames < READ_AHEAD && self.wire.len() < WIRE_TARGET
    }

    pub(crate) fn push(&mut self, op: Op, id: u64, payload: &[u8]) -> io::Result<()> {
        self.push_counted(op, id, payload, payload.len())
    }

    pub(crate) fn push_open(&mut self, id: u64, wire: &[u8], payload_len: usize) -> io::Result<()> {
        self.push_counted(Op::Open, id, wire, payload_len)
    }

    fn push_counted(
        &mut self,
        op: Op,
        id: u64,
        payload: &[u8],
        payload_len: usize,
    ) -> io::Result<()> {
        if !self.room() || payload_len > payload.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        udp_mux::append(&mut self.wire, op, id, payload)?;
        let prior = self.frames.checked_sub(1).map_or(0, |i| self.ends[i].1);
        self.ends[self.frames] = (self.wire.len(), prior + payload_len as u64);
        self.frames += 1;
        Ok(())
    }

    pub(crate) async fn send<W: AsyncWrite + Unpin>(
        &self,
        out: &mut W,
        mut accepted: impl FnMut(u64),
    ) -> io::Result<()> {
        bounded(async {
            let mut written = 0;
            let mut completed = 0;
            let mut charged = 0;
            while written < self.wire.len() {
                let n = out.write(&self.wire[written..]).await?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                written += n;
                if self.ends[completed].0 > written {
                    continue;
                }
                // Preserve the original successful-flush boundary. Commit
                // only whole payloads and never replay a failed suffix.
                out.flush().await?;
                completed = if written == self.wire.len() {
                    self.frames
                } else {
                    self.ends[..self.frames].partition_point(|(end, _)| *end <= written)
                };
                let total = self.ends[completed - 1].1;
                if total > charged {
                    accepted(total - charged);
                    charged = total;
                }
            }
            Ok(())
        })
        .await
    }
}

pub(crate) async fn with_reader<R, F>(
    mut reader: R,
    drive: impl FnOnce(Frames) -> F,
) -> Result<(), CoreError>
where
    R: AsyncRead + Unpin,
    F: Future<Output = Result<(), CoreError>>,
{
    let (tx, rx) = mpsc::channel(READ_AHEAD);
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
    // A full bounded channel stops the reader. Refill it before the
    // driver can spend this turn on continuously ready local datagrams.
    tokio::select! {
        biased;
        () = feed => drive.await,
        result = &mut drive => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_reuses_small_capacity_without_leaking_old_data_or_retaining_large_payloads() {
        WIRE.set(Vec::new());
        let mut batch = Burst::default();
        for _ in 0..READ_AHEAD {
            batch.push(Op::Data, 1, &[7; 64]).unwrap();
        }
        let storage = batch.wire.as_ptr();
        let mut concurrent = Burst::default();
        concurrent.push(Op::Reply, 2, &[9; 64]).unwrap();
        assert_ne!(storage, concurrent.wire.as_ptr());
        drop(batch);
        drop(concurrent);
        let mut next = Burst::default();
        assert_eq!(storage, next.wire.as_ptr());
        assert_eq!(next.wire, b"");
        assert_eq!(next.frames, 0);
        next.push(Op::Data, 3, &[6; 64]).unwrap();
        let mut expected = Vec::new();
        udp_mux::append(&mut expected, Op::Data, 3, &[6; 64]).unwrap();
        assert_eq!(next.wire, expected);
        next.push(Op::Data, 4, &vec![7; WIRE_TARGET * 2]).unwrap();
        drop(next);
        assert_eq!(Burst::default().wire.capacity(), 0);
    }

    #[tokio::test]
    async fn ready_bursts_validate_each_frame_and_keep_ids_lengths_and_order() {
        let mut batch = Burst::default();
        assert!(batch.push(Op::Close, 9, b"unexpected").is_err());
        assert!(batch.push(Op::Data, 0, b"").is_err());
        assert_eq!(batch.frames, 0);
        let mut expected = Vec::new();
        for index in 0..READ_AHEAD {
            let id = u64::try_from(1 + index % 2).unwrap();
            let payload = vec![u8::try_from(index).unwrap(); index * 300];
            batch.push(Op::Data, id, &payload).unwrap();
            expected.push(Packet {
                op: Op::Data,
                id,
                payload,
            });
        }
        assert!(!batch.room());
        assert!(batch.push(Op::Data, 3, b"more").is_err());
        let mut wire = Vec::new();
        let mut billed = Vec::new();
        batch.send(&mut wire, |n| billed.push(n)).await.unwrap();
        assert_eq!(billed, [8_400]);
        let mut input = wire.as_slice();
        for frame in expected {
            assert_eq!(udp_mux::read(&mut input).await.unwrap(), Some(frame));
        }
        assert_eq!(input, b"");
        let mut large = Burst::default();
        large
            .push(
                Op::Reply,
                1,
                &vec![2; relvo_transport::frame::MAX_UDP_DGRAM_LEN],
            )
            .unwrap();
        assert!(!large.room());
    }

    #[tokio::test]
    async fn failed_stream_charges_only_the_flushed_complete_prefix() {
        let mut batch = Burst::default();
        batch.push(Op::Data, 1, b"abc").unwrap();
        let first = batch.wire.len();
        batch.push(Op::Data, 2, b"").unwrap();
        batch.push(Op::Data, 1, b"12345").unwrap();
        let second = batch.wire.len();
        batch.push(Op::Data, 3, b"more").unwrap();
        for limit in 0..batch.wire.len() {
            let mut data = vec![0; limit];
            let mut sink = io::Cursor::new(data.as_mut_slice());
            let mut paid = 0;
            let error = batch.send(&mut sink, |n| paid += n).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WriteZero);
            assert_eq!(data, &batch.wire[..limit]);
            assert_eq!(
                paid,
                u64::from(limit >= first) * 3 + u64::from(limit >= second) * 5
            );
        }
    }

    #[tokio::test]
    async fn ready_frames_refill_the_bounded_queue_before_the_driver_resumes() {
        let mut encoded = Vec::new();
        let count = u64::try_from(READ_AHEAD * 2).unwrap();
        for id in 1..=count {
            udp_mux::write(&mut encoded, Op::Reply, id, b"x")
                .await
                .unwrap();
        }
        with_reader(encoded.as_slice(), |mut frames| async move {
            for first in [1, count / 2 + 1] {
                assert_eq!(frames.max_capacity(), READ_AHEAD);
                for id in first..first + count / 2 {
                    let packet = frames.try_recv().expect("reader was starved").unwrap();
                    assert_eq!(packet.id, id);
                    assert_eq!(packet.payload, b"x");
                }
                assert!(frames.is_empty());
                tokio::task::yield_now().await;
            }
            assert!(frames.recv().await.is_none());
            Ok(())
        })
        .await
        .unwrap();
    }
}
