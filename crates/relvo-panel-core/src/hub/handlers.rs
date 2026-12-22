//! Steady-state agent report handlers (extracted from
//! `session.rs`): route status, traffic, metrics, heartbeat,
//! diag/reachability forwarding, cert renewal, upgrade status.
//! Each returns `false` only when the session must close
//! (outbound failure or a failed status write requiring replay).
//! Other failures reply with `ErrorDetail`
//! where the protocol has a reply slot and keeps the connection.

use std::sync::Arc;

use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    CertRenewRequest, ControlEnvelope, DiagProgressEvent, ErrorDetail, Heartbeat, NodeMetrics,
    ReachabilityProbeResult, TrafficBatchReport, UpgradeStatusReport,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::pending::ReplyKind;
use super::web::{mark_viewer, project_diag_progress};
use super::{Hub, Slot, make_envelope, reply_envelope};
use crate::hub::seams::now_unix;
use crate::traits::PanelEvent;
pub(crate) fn error_detail(code: &str, message: &str) -> Payload {
    Payload::ErrorDetail(ErrorDetail {
        code: code.to_owned(),
        message: message.to_owned(),
        params: std::collections::HashMap::new(),
    })
}

/// Queue an envelope on the session's outbound channel.
/// `false` = session must close (channel closed, or full — the hub
/// disconnects slow nodes instead of blocking or dropping).
pub(crate) fn queue(
    hub: &Hub,
    node_id: Option<Uuid>,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: ControlEnvelope,
) -> bool {
    match outbound.try_send(envelope) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            if let Some(node) = node_id {
                tracing::warn!(node_id = %node, "session outbound full; disconnecting slow node");
                hub.disconnect(node);
            }
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

pub(crate) async fn publish(
    hub: &Hub,
    event_type: &str,
    actor: Option<Uuid>,
    payload: serde_json::Value,
) {
    let event = PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: event_type.to_owned(),
        actor_id: actor,
        payload,
        occurred_at_unix: now_unix(),
    };
    if let Err(err) = hub.event_bus.publish(event).await {
        tracing::warn!(event_type, error = %err, "hub event publish failed");
    }
}

pub(crate) fn node_binding_ok(wire_node_id: &str, authed: Uuid) -> bool {
    wire_node_id.is_empty() || wire_node_id == authed.to_string()
}

pub(super) mod status;

pub(crate) async fn handle_traffic_page(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: &ControlEnvelope,
    frame: &relvo_proto::v1::TrafficPageFrame,
) -> bool {
    // Only the current, revision-checked control connection may
    // request expansion and settlement of an archive.
    if !hub
        .slot(node_id)
        .is_some_and(|slot| slot.tx.same_channel(outbound) && slot.resumed.get().is_some())
    {
        return false;
    }
    let result = async {
        if frame.item_count as usize > hub.limits.max_traffic_items {
            return Err(crate::services::billing::types::validation(
                "traffic replay item limit exceeded",
            ));
        }
        let page = frame
            .unpack()
            .map_err(|_| crate::services::billing::types::validation("invalid traffic frame"))?;
        crate::services::billing::types::validate_page(
            node_id,
            &page,
            hub.limits.max_traffic_items,
        )?;
        hub.traffic.ingest_page(node_id, &page).await
    }
    .await;
    let payload = match result {
        Ok(ack) => Payload::TrafficBatchAck(ack),
        Err(err) => {
            tracing::warn!(%node_id, code = err.code.as_str(), "traffic replay rejected");
            error_detail(err.code.as_str(), "traffic replay rejected")
        }
    };
    queue(
        hub,
        Some(node_id),
        outbound,
        reply_envelope(envelope, payload),
    )
}

pub(crate) async fn handle_traffic(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: &ControlEnvelope,
    report: &TrafficBatchReport,
) -> bool {
    let fail = |code: &'static str, message: String| {
        queue(
            hub,
            Some(node_id),
            outbound,
            reply_envelope(envelope, error_detail(code, &message)),
        )
    };
    if !node_binding_ok(&report.node_id, node_id) {
        // Forged binding: counted zero times, no ack — the agent
        // WAL retains the batch and will surface the error.
        tracing::warn!(node_id = %node_id, wire_node = %report.node_id, seq_id = report.seq_id, "traffic node binding mismatch");
        return fail(
            "node_mismatch",
            "report node_id does not match authenticated node".to_owned(),
        );
    }
    if report.items.len() > hub.limits.max_traffic_items {
        return fail(
            "batch_too_large",
            "traffic batch exceeds hub item cap".to_owned(),
        );
    }
    // Empty wire node_id normalizes to the authenticated node
    // (billing requires a parseable UUID; the seq contract is
    // unchanged — ack only after the flush commits). Route-leg
    // binding is enforced inside the billing engine.
    let mut normalized = report.clone();
    if normalized.node_id.is_empty() {
        normalized.node_id = node_id.to_string();
    }
    match hub.traffic.ingest(node_id, &normalized).await {
        Ok(ack) => queue(
            hub,
            Some(node_id),
            outbound,
            reply_envelope(envelope, Payload::TrafficBatchAck(ack)),
        ),
        Err(err) => {
            tracing::warn!(node_id = %node_id, seq_id = report.seq_id, error = %err, "traffic ingest rejected");
            fail(err.code.as_str(), err.message.clone())
        }
    }
}

pub(crate) async fn handle_metrics(
    hub: &Arc<Hub>,
    node_id: Uuid,
    session: Uuid,
    metrics: &NodeMetrics,
) {
    if !node_binding_ok(&metrics.node_id, node_id) {
        tracing::debug!(node_id = %node_id, "metrics node mismatch dropped");
        return;
    }
    if let Some(sender) = hub.interface_samples.get() {
        let reading = crate::services::rollup::interfaces::Reading::new(
            node_id,
            session,
            metrics,
            now_unix(),
        );
        if sender.try_send(reading).is_err() {
            tracing::debug!(%node_id, "interface history queue unavailable");
        }
    }
    publish(
        hub,
        "node.metrics",
        Some(node_id),
        serde_json::json!({
            "node_id": node_id.to_string(),
            "cpu_pct": metrics.cpu_pct,
            "mem_used_bytes": metrics.mem_used_bytes,
            "mem_total_bytes": metrics.mem_total_bytes,
            "load_1m": metrics.load_1m,
            "active_tcp_conns": metrics.active_tcp_conns,
            "active_udp_sessions": metrics.active_udp_sessions,
            "nic_rx_bps":metrics.nic_rx_bps,
            "nic_tx_bps":metrics.nic_tx_bps,
            "fd_used":metrics.fd_used,
            "fd_limit":metrics.fd_limit,
            "nic_rx_bytes_total": metrics.nic_rx_bytes_total,
            "nic_tx_bytes_total": metrics.nic_tx_bytes_total,
            "agent_version": metrics.agent_version,
            "uptime_secs": metrics.uptime_secs,
        }),
    )
    .await;
    if !metrics.rule_rates.is_empty() {
        publish_rates(hub, node_id, metrics).await;
    }
}

async fn publish_rates(hub: &Hub, node: Uuid, sample: &NodeMetrics) {
    use std::collections::HashSet;
    const MAX_ROWS: usize = 1024;
    if sample.rule_rates.len() > MAX_ROWS {
        return;
    }
    let permitted: HashSet<Uuid> = {
        let Some(sent) = hub.sent.get(&node) else {
            return;
        };
        if sent.snapshot.config_version != sample.config_version {
            return;
        }
        sent.snapshot
            .rules
            .iter()
            .filter_map(|r| r.rule_id.parse().ok())
            .collect()
    };
    let mut seen = HashSet::new();
    let rows: Vec<_> = sample
        .rule_rates
        .iter()
        .filter_map(|row| {
            let id = row.rule_id.parse::<Uuid>().ok()?;
            (permitted.contains(&id) && seen.insert(id)).then_some((id, row))
        })
        .collect();
    // Never accept tenant identity from a reporting agent. Early tenant
    // filtering prevents a DB lookup per unrelated SSE subscriber.
    let ids: Vec<_> = rows.iter().map(|(id, _)| *id).collect();
    let Ok(owners) = hub.snapshots.rate_owners(&ids).await else {
        return;
    };
    for (route_id, row) in rows {
        let Some(owner) = owners.get(&route_id) else {
            continue;
        };
        publish(
            hub,
            "route.rate",
            Some(node),
            serde_json::json!({
                "node_id": node, "route_id": route_id, "workspace_id": owner,
                "version": sample.config_version, "raw_in_bps": row.raw_in_bps,
                "raw_out_bps": row.raw_out_bps, "active_tcp": row.active_tcp,
                "active_udp": row.active_udp, "collected_at_unix": sample.collected_at_unix
            }),
        )
        .await;
    }
}

pub(crate) fn handle_heartbeat(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    heartbeat: &Heartbeat,
) -> bool {
    let Some(slot) = hub
        .slot(node_id)
        .filter(|slot| slot.tx.same_channel(outbound))
    else {
        return false;
    };
    if hub.session_extension.get().is_some() {
        let mut ack = make_envelope(
            Payload::Heartbeat(Heartbeat {
                unix_ts: now_unix(),
                ..Default::default()
            }),
            "",
            "",
        );
        hub.extend_session(node_id, &mut ack);
        if !queue(hub, Some(node_id), outbound, ack) {
            return false;
        }
    }
    sync_crl(
        hub,
        node_id,
        &slot,
        heartbeat.crl_version,
        heartbeat.refresh_crl,
    )
}

/// Retry a requested refresh only until a signed list is available.
/// Never offer a lower version, including on a replacement panel.
pub(super) fn sync_crl(
    hub: &Hub,
    node_id: Uuid,
    slot: &Slot,
    reported: u64,
    refresh: bool,
) -> bool {
    use std::sync::atomic::Ordering;

    if !refresh
        && !slot.crl_seed_pending.load(Ordering::Relaxed)
        && hub
            .crl
            .version_hint()
            .is_some_and(|version| reported >= version)
    {
        return true;
    }
    let (current, update) = match hub.crl.current() {
        Ok(crl) => crl,
        Err(error) => {
            if refresh {
                tracing::warn!(%node_id, %error, "CRL source unavailable during refresh");
                slot.crl_seed_pending.store(true, Ordering::Relaxed);
            }
            return true;
        }
    };
    // A queue failure closes this session. The next one negotiates its own seed.
    let pending = slot.crl_seed_pending.swap(false, Ordering::Relaxed);
    if reported < current || ((refresh || pending) && reported == current) {
        return queue(
            hub,
            Some(node_id),
            &slot.tx,
            make_envelope(Payload::CrlUpdate(update), "", ""),
        );
    }
    true
}

pub(crate) async fn handle_diag_progress(
    hub: &Arc<Hub>,
    node_id: Uuid,
    envelope: &ControlEnvelope,
    event: &DiagProgressEvent,
) -> bool {
    // Pending waiter gets the full proto event (all segments);
    // only the web projection below is capped (see web.rs).
    let (delivered, viewer) = hub.pending.deliver_bound(
        node_id,
        envelope,
        &event.task_id,
        Some(event.seq),
        Some(ReplyKind::Progress),
    );
    // Agent-local segments and periodic sweeps have an internal waiter.
    // Only their correlated parent may publish user-visible events.
    if delivered && viewer.is_none() {
        return true;
    }
    let projection = project_diag_progress(event, hub.snapshots.path_limit());
    let Ok(mut payload) = serde_json::to_value(&projection) else {
        tracing::warn!(task_id = %event.task_id, "diag progress projection failed");
        return true;
    };
    mark_viewer(&mut payload, viewer);
    publish(hub, "diag.progress", Some(node_id), payload).await;
    true
}

pub(crate) async fn handle_reachability(
    hub: &Arc<Hub>,
    node_id: Uuid,
    envelope: &ControlEnvelope,
    result: &ReachabilityProbeResult,
) -> bool {
    let (_, viewer) = hub.pending.deliver_bound(
        node_id,
        envelope,
        &result.probe_id,
        None,
        Some(ReplyKind::Reachability),
    );
    let mut payload = serde_json::json!({
        "probe_id": result.probe_id,
        "reachable": result.reachable,
        "latency_ms": result.latency_ms,
        "resolved_ip": result.resolved_ip,
        "error_message": result.error_message,
    });
    mark_viewer(&mut payload, viewer);
    publish(hub, "reachability.result", Some(node_id), payload).await;
    true
}

pub(crate) async fn handle_cert_renew(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: &ControlEnvelope,
    request: &CertRenewRequest,
) -> bool {
    if !node_binding_ok(&request.node_id, node_id) {
        return queue(
            hub,
            Some(node_id),
            outbound,
            reply_envelope(
                envelope,
                error_detail(
                    "node_mismatch",
                    "cert renew node_id does not match authenticated node",
                ),
            ),
        );
    }
    match hub.certs.renew(node_id, request).await {
        Ok(response) => queue(
            hub,
            Some(node_id),
            outbound,
            reply_envelope(envelope, Payload::CertRenewResponse(response)),
        ),
        Err(err) => queue(
            hub,
            Some(node_id),
            outbound,
            reply_envelope(envelope, error_detail(err.code.as_str(), &err.message)),
        ),
    }
}

pub(crate) async fn handle_upgrade_status(
    hub: &Arc<Hub>,
    node_id: Uuid,
    report: &UpgradeStatusReport,
) {
    if !node_binding_ok(&report.node_id, node_id) {
        return;
    }
    publish(
        hub,
        "upgrade.status",
        Some(node_id),
        serde_json::json!({
            "task_id": report.task_id,
            "node_id": node_id,
            "stage_state": report.stage_state,
            "success": report.success,
            "active_version": report.active_version,
        }),
    )
    .await;
}
