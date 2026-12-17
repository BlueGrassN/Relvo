//! Cooperative shutdown for periodic, HTTP and shutdown flushes.
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use super::{BillingService, flush};
use crate::error::ApiError;

/// The owned lock moves with the write. Cancellation of an HTTP request
/// or timeout of a shutdown waiter cannot drop the transaction or replies.
/// There is at most one spawned writer per service. Even a drain finding
/// an empty queue must wait for that writer before reporting completion.
pub(super) async fn run_flush(service: &BillingService) -> Result<usize, ApiError> {
    let guard = service.inner.flush_lock.clone().lock_owned().await;
    let pending = service.queue_ref().take_pending();
    if pending.is_empty() {
        return Ok(0);
    }
    let writer = service.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let mut batch = FlushGuard(Some(&writer));
        let outcome = flush::settle(&writer, pending).await;
        if let Err(error) = &outcome {
            tracing::error!(%error, "billing transaction failed");
        } else {
            batch.0 = None;
        }
        outcome
    })
    .await
    .map_err(|error| {
        service.queue_ref().record_failure();
        tracing::error!(%error, "billing writer stopped unexpectedly");
        ApiError::internal("billing writer stopped unexpectedly")
    })?
}

// Record errors (including an unwinding writer) before releasing the
// lock. This also covers a writer whose HTTP waiter already went away.
struct FlushGuard<'a>(Option<&'a BillingService>);

impl Drop for FlushGuard<'_> {
    fn drop(&mut self) {
        if let Some(service) = self.0 {
            service.queue_ref().record_failure();
        }
    }
}

impl BillingService {
    /// Stop accepting new batches and wake the periodic worker. A flush
    /// already underway always finishes before the worker exits.
    pub fn begin_shutdown(&self) {
        self.queue_ref().close();
        self.inner.stopping.send_replace(true);
    }

    /// The caller owns the handle and passes it to
    /// [`Self::shutdown_flusher`] for cooperative shutdown.
    #[must_use]
    pub fn spawn_flusher(&self) -> JoinHandle<()> {
        let service = self.clone();
        let mut stopping = self.inner.stopping.subscribe();
        let interval = self.queue_ref().config().flush_interval;
        tokio::spawn(async move {
            while !*stopping.borrow_and_update() {
                tokio::select! {
                    biased;
                    _ = stopping.changed() => break,
                    () = tokio::time::sleep(interval) => {}
                }
                if let Err(error) = service.flush_pending().await {
                    tracing::warn!(%error, "periodic billing flush failed");
                }
            }
        })
    }

    /// Terminal drain for callers without a periodic worker handle.
    /// Use [`Self::flush_pending`] to flush a service that will be reused.
    pub async fn shutdown_and_drain(&self, budget: Duration) -> Result<usize, ApiError> {
        self.shutdown_flusher(None, Instant::now() + budget).await
    }

    /// Both panel binaries use the same absolute shutdown deadline for
    /// joining the periodic worker and settling remaining batches. The
    /// queue is closed before waiting, so a single final flush suffices.
    pub async fn shutdown_flusher(
        &self,
        flusher: Option<JoinHandle<()>>,
        deadline: Instant,
    ) -> Result<usize, ApiError> {
        self.begin_shutdown();
        let drain = async {
            if let Some(worker) = flusher
                && let Err(error) = worker.await
            {
                self.queue_ref().record_failure();
                tracing::error!(%error, "billing flusher stopped unexpectedly");
            }
            let settled = self.flush_pending().await?;
            if self.queue_ref().drain_failed() {
                return Err(ApiError::internal("billing flush failed during shutdown"));
            }
            Ok(settled)
        };
        if Instant::now() < deadline
            && let Ok(result) = timeout_at(deadline, drain).await
            && Instant::now() < deadline
        {
            return result;
        }

        // Writes already handed to the sole writer retain their real
        // post-commit result. Explicitly reject batches still in the queue
        // so no accepted request is left waiting for a stopped worker.
        self.queue_ref().record_failure();
        for pending in self.queue_ref().take_pending() {
            if pending.reply.send(Err(deadline_error())).is_err() {
                tracing::debug!("billing caller disconnected before shutdown deadline");
            }
        }
        Err(deadline_error())
    }
}

fn deadline_error() -> ApiError {
    ApiError::internal("billing shutdown deadline exceeded")
}
