//! Bounded RV datagram pumps for the final egress.
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use relvo_transport::AsyncStream;
use relvo_transport::frame::MAX_UDP_DGRAM_LEN;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::super::{dispatch::frame_error, handshake};
use crate::CoreError;
use crate::metrics::RuleMetrics;
use crate::tcp::pacing::RateBuckets;

use super::elapsed_millis;
async fn forward_udp_requests(
    mut request_rx: mpsc::Receiver<Bytes>,
    socket: &UdpSocket,
    prefix: Bytes,
    buckets: Option<Arc<RateBuckets>>,
    metrics: Option<Arc<RuleMetrics>>,
    activity: Arc<AtomicU64>,
    started: Instant,
) -> io::Result<()> {
    let mut dropped: u64 = 0;
    let mut combined = prefix.to_vec();
    while let Some(packet) = request_rx.recv().await {
        // Both RV and PPv2 DGRAM cap the complete UDP payload at 65,507 bytes.
        let payload = if combined.is_empty() {
            packet.as_ref()
        } else if prefix.len() + packet.len() <= MAX_UDP_DGRAM_LEN {
            combined.extend_from_slice(&packet);
            combined.as_slice()
        } else {
            dropped += 1;
            if dropped == 1 || dropped.is_multiple_of(1000) {
                tracing::warn!(
                    dropped,
                    prefix_len = prefix.len(),
                    packet_len = packet.len(),
                    "dropping oversized UDP datagram exceeding Proxy Protocol prefix limit"
                );
            }
            continue;
        };
        if let Some(buckets) = &buckets {
            buckets.upload.acquire(payload.len()).await;
        }
        if socket.send(payload).await? != payload.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"));
        }
        // Only a successful first datagram consumes the association header.
        combined.clear();
        if let Some(metrics) = &metrics {
            metrics.add_forwarded(packet.len() as u64);
        }
        activity.store(elapsed_millis(started), Ordering::Relaxed);
    }
    Ok(())
}

pub(super) async fn forward_udp(
    stream: &mut dyn AsyncStream,
    socket: UdpSocket,
    prefix: Bytes,
    idle_timeout: Option<Duration>,
    rate_buckets: Option<Arc<RateBuckets>>,
    metrics: Option<Arc<RuleMetrics>>,
) -> Result<(), CoreError> {
    const IDLE: Duration = Duration::from_secs(5);
    // Post-EOF reply window: the configured idle timeout when set, otherwise
    // the historical 5s window. Before EOF an idle timeout (when configured)
    // applies to gaps with no traffic in either direction.
    let post_eof_idle = idle_timeout.unwrap_or(IDLE);
    let started = Instant::now();
    let last_activity = Arc::new(AtomicU64::new(0));
    let (requests, request_rx) = mpsc::channel::<Bytes>(4);
    let (replies, reply_rx) = mpsc::channel(4);
    let reply_metrics = metrics.clone();
    let bridge = async move {
        let send = forward_udp_requests(
            request_rx,
            &socket,
            prefix,
            rate_buckets.clone(),
            metrics,
            Arc::clone(&last_activity),
            started,
        );
        tokio::pin!(send);
        // The extra byte distinguishes a truncated oversized datagram from a valid one.
        let mut packet = vec![0; MAX_UDP_DGRAM_LEN + 1];
        let mut drained = false;
        'packets: loop {
            // Reserve reply capacity before reading a datagram: if the select
            // cancels this branch (request EOF wins), no consumed reply is
            // lost waiting for a full channel.
            let recv_activity = Arc::clone(&last_activity);
            let recv_buckets = rate_buckets.clone();
            let recv = async {
                loop {
                    let permit = replies
                        .reserve()
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                    let size = socket.recv(&mut packet).await?;
                    if size <= MAX_UDP_DGRAM_LEN {
                        if let Some(buckets) = &recv_buckets {
                            buckets.download.acquire(size).await;
                        }
                        recv_activity.store(elapsed_millis(started), Ordering::Relaxed);
                        permit.send(Bytes::copy_from_slice(&packet[..size]));
                        return Ok::<(), io::Error>(());
                    }
                }
            };
            tokio::pin!(recv);
            // Preserve an already-read, rate-limited packet across idle ticks.
            while !drained {
                let tick = idle_timeout.map_or(Duration::from_hours(8760), |idle| {
                    idle.min(Duration::from_millis(100))
                });
                tokio::select! {
                    result = &mut recv => { result?; continue 'packets; }
                    result = &mut send => { result?; drained = true; }
                    () = tokio::time::sleep(tick), if idle_timeout.is_some() => {
                        let idle = idle_timeout.unwrap_or(IDLE);
                        let quiet = started.elapsed().saturating_sub(Duration::from_millis(
                            last_activity.load(Ordering::Relaxed),
                        ));
                        if quiet >= idle {
                            return Ok::<(), io::Error>(());
                        }
                    }
                }
            }
            // After clean request EOF, keep forwarding until no reply arrives within the window.
            let Ok(result) = timeout(post_eof_idle, recv).await else {
                return Ok::<(), io::Error>(());
            };
            result?;
        }
    };
    let framing = crate::udp::pump_with_progress(stream, reply_rx, requests, |size| {
        if let Some(metrics) = &reply_metrics {
            metrics.add_forwarded(size as u64);
        }
    });
    tokio::pin!(framing);
    tokio::select! {
        result = &mut framing => result.map_err(frame_error),
        result = bridge => { result?; handshake(framing).await?.map_err(frame_error) }
    }
}
