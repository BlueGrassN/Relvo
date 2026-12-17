//! Stop all panel workers under a single deadline. Keep the billing
//! flusher separate: it may own a transaction awaiting commit.
use anyhow::{Context, ensure};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::assemble::Assembled;

pub(super) async fn stop(
    panel: &Assembled,
    flusher: JoinHandle<()>,
    workers: [JoinHandle<()>; 4],
    deadline: Instant,
) -> anyhow::Result<()> {
    panel.billing.begin_shutdown();
    for worker in &workers {
        worker.abort();
    }
    let stopped = timeout_at(deadline, async {
        panel.hub.stop_pump().await;
        for worker in workers {
            if let Err(error) = worker.await {
                ensure!(error.is_cancelled(), "panel worker failed: {error}");
            }
        }
        Ok(())
    })
    .await
    .context("panel worker shutdown deadline exceeded");
    let settled = panel
        .billing
        .shutdown_flusher(Some(flusher), deadline)
        .await
        .context("billing drain failed")?;
    tracing::info!(settled, "billing drained on shutdown");
    stopped?
}
