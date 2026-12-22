//! Meter only bytes accepted by the relay destination. Prefixes retained
//! by peek are payload, while the separate Proxy Protocol and RV headers
//! written during dial are outside this meter.

use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use relvo_sys_io::{
    IdleWindow, RelayDirection, SpliceStats,
    splice::{RelayOptions, splice_bidirectional_tcp_with_options},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::pacing::{Activity, RateBuckets, copy_with_progress, with_idle};
use super::{TcpModule, inspect};
use crate::CoreError;

struct LatePeekCtx<'a> {
    client: &'a mut TcpStream,
    upstream: &'a mut TcpStream,
    buckets: &'a Option<Arc<RateBuckets>>,
    idle: Option<Duration>,
    relay_started: Instant,
}

enum LatePeek {
    Continue {
        prefix: Bytes,
        downstream: Bytes,
        splice_idle: Option<IdleWindow>,
    },
    Finished(SpliceStats),
}

impl TcpModule {
    // User billing counts the client-side direction once. Node counters
    // cover both local legs: a forwarded payload byte entered one socket
    // and left the other, independent of the client's direction of travel.
    // These are payload totals, with no estimated transport overhead.
    fn record_write(&self, direction: RelayDirection, bytes: usize) {
        if let Some(metrics) = &self.config.metrics {
            let n = bytes as u64;
            match direction {
                RelayDirection::AtoB => metrics.record_payload(n, 0, n),
                RelayDirection::BtoA => metrics.record_payload(0, n, n),
            }
        }
    }

    fn count_direction<'a>(
        &'a self,
        direction: RelayDirection,
        total: &'a mut u64,
    ) -> impl FnMut(usize) + 'a {
        move |n| {
            *total += n as u64;
            self.record_write(direction, n);
        }
    }

    pub(super) async fn relay_buffered(
        &self,
        (mut rx, mut tx): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
        (up_rx, mut up_tx): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
        mut prefix: Bytes,
    ) -> Result<SpliceStats, CoreError> {
        let mut stats = SpliceStats::default();
        let idle = self.config.idle_timeout;
        let buckets = self.config.rate_buckets();
        let upload_bucket = buckets.as_ref().map(|buckets| buckets.upload.clone());
        let download_bucket = buckets.as_ref().map(|buckets| buckets.download.clone());
        let activity = idle.map(|_| Arc::new(Activity::new(Instant::now())));
        let upload = async {
            if self.needs_late_peek() {
                // `inspect` bounds this first-chunk wait with
                // `peek_timeout()` even when no idle timeout is armed;
                // with one armed, `with_idle` below applies the earlier
                // of the two deadlines.
                prefix = inspect(
                    &mut rx,
                    prefix,
                    &self.config.peek,
                    false,
                    false,
                    self.config.peek_timeout(),
                )
                .await?
                .0;
            }
            let mut rx = BufReader::with_capacity(
                relvo_sys_io::memory::copy_buffer_bytes(),
                prefix.as_ref().chain(rx),
            );
            copy_with_progress(
                &mut rx,
                &mut up_tx,
                activity.as_deref(),
                self.count_direction(RelayDirection::AtoB, &mut stats.a_to_b),
                upload_bucket,
            )
            .await
        };
        let mut up_rx = BufReader::with_capacity(relvo_sys_io::memory::copy_buffer_bytes(), up_rx);
        let download = copy_with_progress(
            &mut up_rx,
            &mut tx,
            activity.as_deref(),
            self.count_direction(RelayDirection::BtoA, &mut stats.b_to_a),
            download_bucket,
        );
        let relay = async { tokio::try_join!(upload, download) };
        let result = match idle.zip(activity.as_deref()) {
            Some((idle, activity)) => with_idle(relay, idle, activity).await,
            None => relay.await,
        };
        stats.fallback_used = true;
        result?;
        Ok(stats)
    }

    /// Relays an admitted client and already connected direct upstream. This stage never dials.
    /// `prefix` contains client bytes retained by Proxy Protocol parsing or pre-dial peek.
    pub async fn relay_direct(
        &self,
        mut client: TcpStream,
        mut upstream: TcpStream,
        mut prefix: Bytes,
    ) -> Result<SpliceStats, CoreError> {
        let idle = self.config.idle_timeout;
        let relay_started = Instant::now();
        #[cfg(target_os = "linux")]
        super::backpressure::configure(&client, &upstream, &self.config.direct_options);
        let buckets = self.config.rate_buckets();
        let mut splice_idle = idle.map(IdleWindow::new);
        let mut downstream = Bytes::new();
        let mut stats = SpliceStats::default();
        if self.needs_late_peek() {
            client.set_nodelay(true)?;
            upstream.set_nodelay(true)?;
            let ctx = LatePeekCtx {
                client: &mut client,
                upstream: &mut upstream,
                buckets: &buckets,
                idle,
                relay_started,
            };
            match self.late_peek(ctx, prefix, &mut stats).await? {
                LatePeek::Finished(done) => return Ok(done),
                LatePeek::Continue {
                    prefix: peeked_prefix,
                    downstream: peeked_downstream,
                    splice_idle: remaining_idle,
                } => {
                    prefix = peeked_prefix;
                    downstream = peeked_downstream;
                    splice_idle = remaining_idle;
                }
            }
        }
        let report = |direction, bytes| self.record_write(direction, bytes);
        let options = RelayOptions {
            idle_timeout: splice_idle,
            on_write: self.config.metrics.as_ref().map(|_| &report as &_),
        };
        let mut spliced = match &buckets {
            Some(buckets) => {
                buckets
                    .relay_with_options(
                        client,
                        upstream,
                        &prefix,
                        &downstream,
                        &self.pipes,
                        options,
                    )
                    .await?
            }
            None => {
                splice_bidirectional_tcp_with_options(
                    client,
                    upstream,
                    &prefix,
                    &downstream,
                    &self.pipes,
                    options,
                )
                .await?
            }
        };
        // Only the returned statistics need combining. Each write has
        // already reached the live counters in its own phase.
        spliced.b_to_a += stats.b_to_a;
        Ok(spliced)
    }

    async fn late_peek(
        &self,
        ctx: LatePeekCtx<'_>,
        prefix: Bytes,
        stats: &mut SpliceStats,
    ) -> Result<LatePeek, CoreError> {
        let LatePeekCtx {
            client,
            upstream,
            buckets,
            idle,
            relay_started,
        } = ctx;
        let downstream: Bytes;
        // One activity clock spans the peek phase and the splice that
        // follows: greeting writes stamp it, and whatever idle time is
        // left when the peek finishes is handed to the splice (which
        // times from its own start), so late-peek + idle_timeout no
        // longer forces the whole connection onto the buffered path.
        let activity = idle.map(|_| Arc::new(Activity::new(relay_started)));
        let (rx, mut tx) = client.split();
        let mut greeting = BufReader::new(&mut *upstream);
        let (prefix, downstream_done) = {
            let download_bucket = buckets.as_ref().map(|buckets| buckets.download.clone());
            let peek_phase = async {
                // `inspect` applies `peek_timeout()` to the first-chunk
                // wait itself, so this phase is bounded even when no idle
                // timeout is armed; with one armed, `with_idle` applies
                // whichever deadline expires first.
                let peek = inspect(
                    rx,
                    prefix,
                    &self.config.peek,
                    false,
                    false,
                    self.config.peek_timeout(),
                );
                tokio::pin!(peek);
                tokio::select! {
                    result = &mut peek => Ok((result?.0, false)),
                    result = copy_with_progress(&mut greeting, &mut tx, activity.as_deref(), self.count_direction(RelayDirection::BtoA, &mut stats.b_to_a), download_bucket) => {
                        result?;
                        Ok((peek.await?.0, true))
                    }
                }
            };
            match (idle, activity.as_deref()) {
                (Some(duration), Some(activity)) => with_idle(peek_phase, duration, activity).await,
                _ => peek_phase.await,
            }?
        };
        if downstream_done {
            let mut rx = BufReader::with_capacity(
                relvo_sys_io::memory::copy_buffer_bytes(),
                prefix.as_ref().chain(client),
            );
            let upload_bucket = buckets.as_ref().map(|buckets| buckets.upload.clone());
            let upload = copy_with_progress(
                &mut rx,
                &mut *upstream,
                activity.as_deref(),
                self.count_direction(RelayDirection::AtoB, &mut stats.a_to_b),
                upload_bucket,
            );
            match (idle, activity.as_deref()) {
                (Some(duration), Some(activity)) => with_idle(upload, duration, activity).await,
                _ => upload.await,
            }?;
            stats.fallback_used = true;
            return Ok(LatePeek::Finished(std::mem::take(stats)));
        }
        downstream = Bytes::copy_from_slice(greeting.buffer());
        let splice_idle = match (idle, activity.as_deref()) {
            (Some(duration), Some(activity)) => {
                let elapsed = activity.elapsed_since_write();
                if elapsed >= duration {
                    return Err(CoreError::Io(io::ErrorKind::TimedOut.into()));
                }
                // Hand the splice the full window plus its current age:
                // passing only the remaining time would shrink every
                // later window that a fresh write restarts.
                Some(IdleWindow::with_already_elapsed(duration, elapsed))
            }
            _ => idle.map(IdleWindow::new),
        };
        Ok(LatePeek::Continue {
            prefix,
            downstream,
            splice_idle,
        })
    }

    fn needs_late_peek(&self) -> bool {
        let p = &self.config.peek;
        let inspect_payload = p.block_bt || p.block_plain_http || p.reject_empty_sni;
        inspect_payload && !p.require_tls && !self.config.peek_for_sni
    }
}
