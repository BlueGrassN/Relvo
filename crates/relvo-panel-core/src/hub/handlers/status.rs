//! Commit consecutive route status reports before publishing events.

pub(in crate::hub) mod buffer;

use relvo_proto::v1::{
    ControlEnvelope, RouteNodeStatusReport, SyncState, control_envelope::Payload,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{Hub, error_detail, node_binding_ok, publish, queue, reply_envelope};
use crate::error::ApiError;
use crate::hub::seams::{RouteStatusUpsert, StatusResult};

fn row(
    node_id: Uuid,
    route_id: Uuid,
    report: &RouteNodeStatusReport,
    version: i64,
) -> RouteStatusUpsert {
    let state = match SyncState::try_from(report.sync_state) {
        Ok(SyncState::Applied) => "synced",
        Ok(SyncState::Bound) => "bound",
        Ok(SyncState::Received) => "received",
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
        actual_listen_port: (matches!(state, "synced" | "bound") && report.error.is_none())
            .then(|| {
                u16::try_from(report.actual_listen_port)
                    .ok()
                    .and_then(std::num::NonZeroU16::new)
            })
            .flatten(),
    }
}

type Validated = Result<(Uuid, i64), (&'static str, &'static str)>;

fn validate(node: Uuid, report: &RouteNodeStatusReport) -> Validated {
    if !node_binding_ok(&report.node_id, node) {
        tracing::warn!(%node, "route status node binding mismatch");
        return Err((
            "node_mismatch",
            "report node_id does not match authenticated node",
        ));
    }
    match SyncState::try_from(report.sync_state) {
        Ok(SyncState::Applied | SyncState::Bound) if report.error.is_none() => {}
        Ok(SyncState::Received) if report.error.is_none() && report.actual_listen_port == 0 => {}
        Ok(SyncState::Pending | SyncState::Failed) if report.actual_listen_port == 0 => {}
        _ => return Err(("invalid_status", "inconsistent route status")),
    }
    if report.actual_listen_port > u32::from(u16::MAX) {
        return Err(("invalid_port", "invalid reported listener port"));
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
    batch: &mut [buffer::Message],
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
    for item in batch {
        let envelope = &item.envelope;
        let Some(Payload::RouteStatusReport(report)) = &envelope.payload else {
            return false;
        };
        let Some(validated) = item.validated else {
            return false;
        };
        let (id, version) = match validated {
            Ok(valid) => valid,
            Err((code, message)) => {
                if !fail(envelope, code, message) {
                    return false;
                }
                continue;
            }
        };
        let confirmation = item.confirmation.take();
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

// Never commit an acknowledgement for a withheld rule, or a successful
// bind at a port other than the one actually sent to this session.
async fn store_current(
    hub: &Hub,
    prepared: &crate::hub::stages::Prepared,
    rows: &[RouteStatusUpsert],
) -> Result<Vec<StatusResult>, ApiError> {
    let mut rejected = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if let Some(result) = prepared.reject(row) {
            rejected.push((i, result));
        }
    }
    let filtered;
    let accepted = if rejected.is_empty() {
        rows
    } else {
        filtered = rows
            .iter()
            .enumerate()
            .filter(|(i, _)| !rejected.iter().any(|(j, _)| j == i))
            .map(|(_, row)| row.clone())
            .collect::<Vec<_>>();
        &filtered
    };
    let mut results = if let Some(first) = accepted.first() {
        let node = first.node_id;
        let confirmation = hub.sent.get(&node).and_then(|sent| {
            (!sent.confirmed
                && accepted.iter().any(RouteStatusUpsert::confirms_view)
                && sent.retry_status.iter().all(|id| {
                    accepted
                        .iter()
                        .any(|row| row.route_id == *id && row.confirms_view())
                }))
            .then(|| sent.snapshot.confirmation(node, &sent.expected_hash))
        });
        hub.statuses
            .upsert_bound(hub.snapshots.as_ref(), accepted, confirmation)
            .await?
    } else {
        Vec::new()
    };
    if results.len() != accepted.len() {
        return Err(ApiError::internal("incomplete route status sink response"));
    }
    for (index, result) in rejected {
        results.insert(index, result);
    }
    Ok(results)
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
    let guard = lock.lock().await;
    let slot = hub.slot(node).filter(|s| s.tx.same_channel(outbound))?;
    let results = store_current(hub, &slot.prepared, rows).await;
    let mut changed = Vec::new();
    let mut require_replay = None;
    if let Some(mut sent) = hub.sent.get_mut(&node) {
        for (index, row) in rows.iter().enumerate() {
            match results.as_ref().ok().and_then(|values| values.get(index)) {
                Some(StatusResult::Stored) => {
                    if row.confirms_view()
                        && u64::try_from(row.applied_version) == Ok(sent.snapshot.config_version)
                    {
                        sent.confirmed = true;
                    }
                    sent.retry_status.remove(&row.route_id);
                    if slot.prepared.report(&sent.snapshot, row) {
                        changed.push(row.route_id);
                    }
                }
                None | Some(StatusResult::Failed(_)) => {
                    // Bound retries by the signed generation even if a peer
                    // supplies arbitrary rule IDs during a database outage.
                    let id = row.route_id.to_string();
                    if u64::try_from(row.applied_version) == Ok(sent.snapshot.config_version)
                        && sent.snapshot.rules.iter().any(|rule| rule.rule_id == id)
                    {
                        sent.retry_status.insert(row.route_id);
                        require_replay = Some(sent.snapshot.config_version);
                    }
                }
                Some(StatusResult::Unbound | StatusResult::Superseded) => {}
            }
        }
        if require_replay.is_some() || !sent.retry_status.is_empty() {
            sent.confirmed = false;
        }
    }
    if let Some(version) = require_replay
        && let Err(error) = hub.statuses.require_replay(node, version).await
    {
        tracing::warn!(%node, version, %error, "unable to invalidate the stored view confirmation");
    }
    drop(guard);
    for id in changed {
        publish(
            hub,
            "route.stage_changed",
            Some(node),
            serde_json::json!({"route_id": id}),
        )
        .await;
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
