//! Drain only immediately available, consecutive, distinct route reports.
//! Preserve FIFO across non-status messages and repeated keys, including
//! a tunnel recovery arriving immediately behind a failed bind.

use std::collections::HashSet;

use prost::Message as _;
use relvo_proto::v1::{
    ControlEnvelope, RouteNodeStatusReport, SyncState, control_envelope::Payload,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{Hub, error_detail, node_binding_ok, publish, queue, reply_envelope};
use crate::error::ApiError;
use crate::hub::seams::{RouteStatusUpsert, StatusResult};

const MAX_BATCH: usize = 32;
// Avoid retaining an entire queue of maximum-size messages while writing
// one batch. Allow a single large frame to make progress on its own.
const MAX_BATCH_BYTES: usize = 256 * 1024;

fn row(
    node_id: Uuid,
    route_id: Uuid,
    report: &RouteNodeStatusReport,
    version: i64,
) -> RouteStatusUpsert {
    let state = match SyncState::try_from(report.sync_state) {
        Ok(SyncState::Applied) => "synced",
        Ok(SyncState::Failed) => "failed",
        _ => "pending",
    };
    let last_error = report
        .error
        .as_ref()
        .map(|err| {
            format!("{}: {}", err.code, err.message)
                .chars()
                .take(500)
                .collect()
        })
        .unwrap_or_default();
    RouteStatusUpsert {
        route_id,
        node_id,
        state: state.to_owned(),
        last_error,
        applied_version: version,
    }
}

fn route_id(envelope: &ControlEnvelope) -> Option<Uuid> {
    let Some(Payload::RouteStatusReport(report)) = &envelope.payload else {
        return None;
    };
    Uuid::parse_str(&report.rule_id).ok()
}

pub(in crate::hub) async fn handle(
    hub: &Hub,
    node: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    first: ControlEnvelope,
    inbound: &mut mpsc::Receiver<ControlEnvelope>,
    deferred: &mut Option<ControlEnvelope>,
) -> bool {
    let mut seen: HashSet<_> = route_id(&first).into_iter().collect();
    let limit = hub.limits.inbound_per_node.clamp(1, MAX_BATCH);
    let mut bytes = first.encoded_len();
    let mut batch = vec![first];
    while batch.len() < limit && bytes < MAX_BATCH_BYTES {
        let Ok(next) = inbound.try_recv() else { break };
        bytes = bytes.saturating_add(next.encoded_len());
        if bytes > MAX_BATCH_BYTES || !route_id(&next).is_some_and(|id| seen.insert(id)) {
            *deferred = Some(next);
            break;
        }
        batch.push(next);
    }
    persist(hub, node, outbound, &batch).await
}

fn validate(
    node: Uuid,
    report: &RouteNodeStatusReport,
) -> Result<(Uuid, i64), (&'static str, &'static str)> {
    if !node_binding_ok(&report.node_id, node) {
        tracing::warn!(%node, "route status node binding mismatch");
        return Err((
            "node_mismatch",
            "report node_id does not match authenticated node",
        ));
    }
    let id = Uuid::parse_str(&report.rule_id)
        .map_err(|_| ("invalid_rule_id", "rule_id is not a valid UUID"))?;
    let version = i64::try_from(report.version)
        .map_err(|_| ("route_not_bound", "invalid route status version"))?;
    Ok((id, version))
}

async fn persist(
    hub: &Hub,
    node: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    batch: &[ControlEnvelope],
) -> bool {
    let fail = |envelope: &ControlEnvelope, code: &str, message: &str| {
        queue(
            hub,
            Some(node),
            outbound,
            reply_envelope(envelope, error_detail(code, message)),
        )
    };
    let mut rows = Vec::with_capacity(batch.len());
    let mut replies = Vec::with_capacity(batch.len());
    for envelope in batch {
        let Some(Payload::RouteStatusReport(report)) = &envelope.payload else {
            return false;
        };
        let (id, version) = match validate(node, report) {
            Ok(valid) => valid,
            Err((code, message)) => {
                if !fail(envelope, code, message) {
                    return false;
                }
                continue;
            }
        };
        // Capture before any await, including the lock. A speculative
        // report cannot wait for a matching port allocation to appear.
        let confirmation = hub.port_report(node, id, outbound, report);
        rows.push(row(node, id, report, version));
        replies.push((envelope, report, confirmation));
    }
    if rows.is_empty() {
        return true;
    }
    let outcomes = match commit(hub, node, outbound, &rows).await {
        Some(Ok(results)) => results,
        None => return false,
        Some(Err(error)) => {
            tracing::warn!(%node, %error, "route status transaction failed; closing for replay");
            for (envelope, _, _) in replies {
                if !fail(
                    envelope,
                    "status_persist_failed",
                    "route status could not be persisted",
                ) {
                    break;
                }
            }
            // Existing agents only resume after authentication. Drain the
            // error replies and let their normal reconnect backoff pace retries.
            return false;
        }
    };
    let mut keep_open = true;
    for (((envelope, report, confirmation), result), row) in
        replies.into_iter().zip(outcomes).zip(rows)
    {
        match result {
            StatusResult::Stored => {
                if let Some(bound) = confirmation {
                    bound.deliver(hub);
                }
                publish_status(hub, node, row.route_id, report).await;
            }
            StatusResult::Unbound => {
                tracing::warn!(%node, "unbound route status rejected");
                if !fail(
                    envelope,
                    "route_not_bound",
                    "node does not serve this route",
                ) {
                    return false;
                }
            }
            StatusResult::Superseded => {
                tracing::debug!(%node, version=report.version, "superseded route status ignored");
            }
            StatusResult::Failed(error) => {
                keep_open = false;
                tracing::warn!(%node, %error, "route status upsert failed");
                if !fail(
                    envelope,
                    "status_persist_failed",
                    "route status could not be persisted",
                ) {
                    return false;
                }
            }
        }
    }
    keep_open
}

// Serialize replacement sessions and signed view changes with this small
// transaction. Release the lock before error replies and event publication.
async fn commit(
    hub: &Hub,
    node: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    rows: &[RouteStatusUpsert],
) -> Option<Result<Vec<StatusResult>, ApiError>> {
    let lock = hub.push_lock(node);
    let _guard = lock.lock().await;
    if !hub.slot(node).is_some_and(|s| s.tx.same_channel(outbound)) {
        return None;
    }
    let mut results = hub
        .statuses
        .upsert_bound(hub.snapshots.as_ref(), rows)
        .await;
    if results
        .as_ref()
        .is_ok_and(|values| values.len() != rows.len())
    {
        results = Err(ApiError::internal("incomplete route status sink response"));
    }
    if let Some(mut sent) = hub.sent.get_mut(&node) {
        for (index, row) in rows.iter().enumerate() {
            match results.as_ref().ok().and_then(|values| values.get(index)) {
                Some(StatusResult::Stored) => {
                    sent.retry_status.remove(&row.route_id);
                }
                None | Some(StatusResult::Failed(_)) => {
                    // Bound retries by the signed generation even if a peer
                    // supplies arbitrary rule IDs during a database outage.
                    let id = row.route_id.to_string();
                    if sent.snapshot.rules.iter().any(|rule| rule.rule_id == id) {
                        sent.retry_status.insert(row.route_id);
                    }
                }
                Some(StatusResult::Unbound | StatusResult::Superseded) => {}
            }
        }
    }
    Some(results)
}

async fn publish_status(hub: &Hub, node: Uuid, route_id: Uuid, report: &RouteNodeStatusReport) {
    publish(
        hub,
        "route.status",
        Some(node),
        serde_json::json!({
            "node_id": node.to_string(),
            "route_id": route_id.to_string(),
            "version": report.version,
            "sync_state": report.sync_state,
            "actual_listen_port": report.actual_listen_port,
            "error_code": report.error.as_ref().map(|e| e.code.clone()),
        }),
    )
    .await;
}
