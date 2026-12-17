//! Stream the current verified generation's reconcile results without
//! occupying the telemetry queue or blocking the supervisor. A generation
//! reports every rule, so a newer one replaces any unsent older results.

use std::collections::VecDeque;
use std::sync::Mutex;

use relvo_proto::v1::{ControlEnvelope, RouteNodeStatusReport, control_envelope::Payload};
use tokio::sync::Notify;

use super::{make_envelope, now_unix};

#[derive(Default)]
struct Batch {
    correlation: String,
    reply_to: String,
    ready: VecDeque<RouteNodeStatusReport>,
}

#[derive(Default)]
pub(crate) struct Reports {
    batch: Mutex<Batch>,
    changed: Notify,
}

impl Reports {
    pub(crate) fn replace(&self, request: &ControlEnvelope, reports: Vec<RouteNodeStatusReport>) {
        let mut batch = self
            .batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !batch.ready.is_empty() {
            tracing::info!(
                remaining = batch.ready.len(),
                "new reconcile superseded unsent route reports"
            );
        }
        batch
            .correlation
            .clone_from(if request.correlation_id.is_empty() {
                &request.msg_id
            } else {
                &request.correlation_id
            });
        batch.reply_to.clone_from(&request.msg_id);
        batch.ready = reports.into();
        self.changed.notify_one();
    }

    /// The supervisor drains this subset at most once per generation.
    pub(crate) fn recovered(&self, pending: &mut Vec<RouteNodeStatusReport>, now: i64) {
        if pending.is_empty() {
            return;
        }
        let mut batch = self
            .batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for mut status in pending.drain(..) {
            status.reported_at_unix = now;
            batch.ready.push_back(status);
        }
        self.changed.notify_one();
    }

    /// Single consumer. Never remove an item on a cancelled wait. On a
    /// reconnect, a fresh snapshot fences the previous session's replies
    /// until the supervisor has actually verified and reconciled it.
    pub(super) async fn next(&self, request: Option<&str>) -> ControlEnvelope {
        loop {
            {
                let mut batch = self
                    .batch
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if request.is_none_or(|id| id == batch.reply_to)
                    && let Some(status) = batch.ready.pop_front()
                {
                    return make_envelope(
                        Payload::RouteStatusReport(status),
                        &batch.correlation,
                        &batch.reply_to,
                        now_unix(),
                    );
                }
            }
            self.changed.notified().await;
        }
    }

    /// Preserve FIFO on a failed write, including a failure followed by a
    /// tunnel recovery for the same route and version.
    pub(super) fn retry(&self, envelope: ControlEnvelope) {
        let mut batch = self
            .batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if envelope.reply_to == batch.reply_to
            && let Some(Payload::RouteStatusReport(report)) = envelope.payload
        {
            batch.ready.push_front(report);
        } else {
            tracing::info!("failed route report superseded during send");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::v1::SyncState;

    fn request(id: &str) -> ControlEnvelope {
        ControlEnvelope {
            msg_id: id.to_owned(),
            correlation_id: "correlation".into(),
            ..Default::default()
        }
    }

    fn status(id: u64) -> RouteNodeStatusReport {
        RouteNodeStatusReport {
            rule_id: id.to_string(),
            version: 10,
            sync_state: SyncState::Applied.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn burst_preserves_order_and_retries_before_recovery() {
        let reports = Reports::default();
        let mut rows: Vec<_> = (0..10_000).map(status).collect();
        rows[0].sync_state = SyncState::Failed.into();
        reports.replace(&request("batch"), rows);
        let first = reports.next(Some("batch")).await;
        let mut recovered = vec![status(0)];
        reports.recovered(&mut recovered, 30);
        assert_eq!(recovered, [] as [RouteNodeStatusReport; 0]);
        reports.retry(first);
        for id in 0..10_000 {
            let item = reports.next(Some("batch")).await;
            assert_eq!(item.reply_to, "batch");
            assert_eq!(item.correlation_id, "correlation");
            let Some(Payload::RouteStatusReport(row)) = item.payload else {
                panic!("route status")
            };
            assert_eq!(row.rule_id, id.to_string());
            let expected = if id == 0 {
                SyncState::Failed
            } else {
                SyncState::Applied
            };
            assert_eq!(row.sync_state, i32::from(expected));
        }
        let Some(Payload::RouteStatusReport(last)) = reports.next(None).await.payload else {
            panic!("recovery")
        };
        assert_eq!(last.rule_id, "0");
        assert_eq!(last.reported_at_unix, 30);
        assert_eq!(last.sync_state, i32::from(SyncState::Applied));
    }

    #[tokio::test]
    async fn matching_version_does_not_authorize_another_request() {
        let reports = Reports::default();
        reports.replace(&request("first"), vec![status(1), status(2)]);
        let interrupted = reports.next(None).await;
        let waiting = reports.next(Some("second"));
        tokio::pin!(waiting);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        reports.replace(&request("second"), vec![status(3)]);
        reports.retry(interrupted);
        let Some(Payload::RouteStatusReport(current)) = waiting.await.payload else {
            panic!("replacement")
        };
        assert_eq!(current.rule_id, "3");
        assert!(futures_util::poll!(Box::pin(reports.next(None))).is_pending());
    }
}
