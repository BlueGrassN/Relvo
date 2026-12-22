//! Stream the current verified generation's reconcile results without
//! occupying the telemetry queue or blocking the supervisor. A fresh sync
//! fences even an earlier connection that reused the same wire message ID.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

use relvo_proto::v1::{ControlEnvelope, RouteNodeStatusReport, control_envelope::Payload};
use tokio::sync::Notify;

use super::{make_envelope, now_unix};

fn delta_ids(request: &ControlEnvelope) -> Option<std::collections::BTreeSet<uuid::Uuid>> {
    match request.payload.as_ref() {
        Some(Payload::SignedDeltaBatch(batch)) => Some(crate::runtime::delta_touched_ids(batch)),
        _ => None,
    }
}

#[derive(Default)]
struct Batch {
    requested: u64,
    session_epoch: String,
    ticket: u64,
    correlation: String,
    reply_to: String,
    ready: VecDeque<RouteNodeStatusReport>,
    // Drain after the changed rules. Keep the reconciler's allocation so
    // publishing a delta does not copy the entire batch under the socket lock.
    retained: VecDeque<RouteNodeStatusReport>,
    // Final ACKs for retained rows of a verified delta precede any
    // subsequent recovery. No generation or listener is owned here.
    delta: Option<Box<dyn ExactSizeIterator<Item = RouteNodeStatusReport> + Send>>,
}

impl Batch {
    fn pop(&mut self) -> Option<RouteNodeStatusReport> {
        self.ready
            .pop_front()
            .or_else(|| self.delta.as_mut()?.next())
            .or_else(|| self.retained.pop_front())
    }

    fn complete(&mut self, changed: Vec<RouteNodeStatusReport>) {
        use relvo_proto::v1::SyncState;
        for row in &changed {
            if row.sync_state == i32::from(SyncState::Applied) && row.error.is_none() {
                let mut bound = row.clone();
                bound.sync_state = SyncState::Bound.into();
                self.ready.push_back(bound);
            }
        }
        self.ready.extend(changed);
    }
}

#[derive(Default)]
pub(crate) struct Reports {
    batch: Mutex<Batch>,
    changed: Notify,
}

impl Reports {
    fn lock(&self) -> MutexGuard<'_, Batch> {
        self.batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Only the socket loop issues tickets and polls the status queue. A delayed
    /// supervisor response cannot drain after a later request, even if
    /// its wire ID and the snapshot version are identical.
    pub(super) fn begin(&self, session_epoch: &str) -> u64 {
        let mut batch = self.lock();
        batch.requested = batch.requested.wrapping_add(1);
        session_epoch.clone_into(&mut batch.session_epoch);
        batch.requested
    }

    pub(crate) fn session_epoch(&self, ticket: u64) -> Option<String> {
        let batch = self.lock();
        (ticket == batch.requested).then(|| batch.session_epoch.clone())
    }

    pub(crate) fn replace(
        &self,
        ticket: u64,
        request: &ControlEnvelope,
        reports: Vec<RouteNodeStatusReport>,
    ) {
        let mut batch = self.lock();
        if ticket != batch.requested {
            return;
        }
        batch.ticket = ticket;
        batch
            .correlation
            .clone_from(if request.correlation_id.is_empty() {
                &request.msg_id
            } else {
                &request.correlation_id
            });
        batch.reply_to.clone_from(&request.msg_id);
        let ready = std::mem::replace(&mut batch.ready, reports.into());
        let retained = std::mem::take(&mut batch.retained);
        let delta = batch.delta.take();
        // Destroy superseded report vectors only after releasing the socket lock.
        drop(batch);
        self.changed.notify_one();
        let remaining =
            ready.len() + retained.len() + delta.as_ref().map_or(0, ExactSizeIterator::len);
        if remaining != 0 {
            tracing::info!(remaining, "new reconcile superseded unsent route reports");
        }
    }

    /// Start the report only after the signed view and its dependencies
    /// were checked. This can drain while the runtime is binding listeners.
    pub(crate) fn verified(
        &self,
        ticket: u64,
        request: &ControlEnvelope,
        generation: &crate::snapshot::Snapshot,
        node: uuid::Uuid,
        now: i64,
    ) {
        let node = node.to_string();
        // A row-version advance doesn't resend the retained rules. Reporting
        // all of them as newly received would put thousands of unrelated
        // writes in front of the changed rule's final acknowledgement.
        let received = |rule: &relvo_proto::v1::RuleSpec| RouteNodeStatusReport {
            node_id: node.clone(),
            rule_id: rule.rule_id.clone(),
            version: rule.version,
            sync_state: relvo_proto::v1::SyncState::Received.into(),
            reported_at_unix: now,
            ..Default::default()
        };
        let rows = match delta_ids(request) {
            Some(ids) => ids
                .iter()
                .filter_map(|id| generation.rules.get(id))
                .map(received)
                .collect(),
            None => generation.rules.values().map(received).collect(),
        };
        self.replace(ticket, request, rows);
    }

    /// Preserve any unsent receipt rows for this exact sync ticket. For a
    /// resume check there is no new verified view, only the active status.
    pub(crate) fn complete(
        &self,
        ticket: u64,
        request: &ControlEnvelope,
        rows: Vec<RouteNodeStatusReport>,
    ) {
        // Prioritize the actual delta before taking the queue lock. Every
        // retained route still gets its independently checked final status,
        // including failures and updated listener ports. Do not manufacture
        // any success for a deleted rule.
        let mut retained = rows;
        let changed: Vec<_> = match delta_ids(request) {
            Some(ids) => retained
                .extract_if(.., |row| {
                    uuid::Uuid::parse_str(&row.rule_id).is_ok_and(|id| ids.contains(&id))
                })
                .collect(),
            None => std::mem::take(&mut retained),
        };
        let mut batch = self.lock();
        if ticket != batch.requested {
            return;
        }
        if ticket != batch.ticket {
            drop(batch);
            self.replace(
                ticket,
                request,
                changed.into_iter().chain(retained).collect(),
            );
            return;
        }
        batch.complete(changed);
        batch.retained = retained.into();
        self.changed.notify_one();
    }

    /// A changed delta always starts with `verified()`. Discard both portions
    /// together if a newer request, even on the same connection, won the race.
    pub(crate) fn complete_delta(
        &self,
        ticket: u64,
        changed: Vec<RouteNodeStatusReport>,
        retained: impl ExactSizeIterator<Item = RouteNodeStatusReport> + Send + 'static,
    ) {
        let retained = Box::new(retained);
        let mut batch = self.lock();
        if ticket != batch.requested || ticket != batch.ticket {
            return;
        }
        batch.complete(changed);
        batch.delta = Some(retained);
        self.changed.notify_one();
    }

    /// The supervisor drains this subset at most once per generation.
    pub(crate) fn recovered(&self, pending: &mut Vec<RouteNodeStatusReport>, now: i64) {
        if pending.is_empty() {
            return;
        }
        let mut batch = self.lock();
        if batch.requested != batch.ticket {
            pending.clear();
            return;
        }
        for mut status in pending.drain(..) {
            status.reported_at_unix = now;
            batch.retained.push_back(status);
        }
        self.changed.notify_one();
    }

    /// Single consumer. Never remove an item on a cancelled wait. On a
    /// reconnect, a fresh snapshot fences the previous session's replies
    /// until the supervisor has actually verified and reconciled it.
    pub(super) async fn next(&self) -> (u64, ControlEnvelope) {
        loop {
            {
                let mut batch = self.lock();
                if batch.requested == batch.ticket
                    && let Some(status) = batch.pop()
                {
                    return (
                        batch.ticket,
                        make_envelope(
                            Payload::RouteStatusReport(status),
                            &batch.correlation,
                            &batch.reply_to,
                            now_unix(),
                        ),
                    );
                }
            }
            self.changed.notified().await;
        }
    }

    /// Preserve FIFO on a failed write, including a failure followed by a
    /// tunnel recovery for the same route and version.
    pub(super) fn retry(&self, ticket: u64, envelope: ControlEnvelope) {
        let mut batch = self.lock();
        if ticket == batch.ticket
            && ticket == batch.requested
            && let Some(Payload::RouteStatusReport(report)) = envelope.payload
        {
            batch.ready.push_front(report);
        } else {
            tracing::info!("failed route report superseded during send");
        }
    }
}

mod tests;
