//! Event-bus pump for `route.changed` fan-out in fixed windows
//! configured in `HubLimits`, quota hint projection, and lag resync.
//!
//! Hint projection (documented mapping): the landed billing events
//! carry `route_id`, `traffic_used_bytes`, `traffic_limit_bytes`
//! (+ `cutoff_mode` string / `grant_exhausted` on exceed) but no
//! user id. The hub resolves route -> workspace -> first member
//! user (`HintSource`), remaining = `limit - used` clamped at 0
//! (0 when the route limit is absent, e.g. grant exhaustion),
//! `quota_alert` -> `SOFT_WARNING`, `quota_exceeded` -> `HARD_FUSE`
//! and cutoff `hard_cut` ->
//! `FORCE_TERMINATE`, `graceful_drain` -> `KEEP_EXISTING`.
//! `version` is a hub-local per-user monotonic counter.
//!
//! Lag policy: a broadcast `Lagged` (pump or debounce collector)
//! marks every connected node dirty and pushes current snapshots
//! (unchanged nodes no-op via hash equality), so lost events
//! resync instead of leaving agents stale until reconnect.

use std::collections::HashSet;
use std::sync::Arc;

use futures_util::StreamExt as _;
use relvo_proto::v1::QuotaBudgetHint;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use super::Hub;
use super::seams::now_unix;
use crate::traits::PanelEvent;

/// These changes can affect *other* receivers that trust the changed
/// ingress, relay, or group. An empty topology hint avoids publishing
/// the membership/peer graph on the shared event stream.
fn global_view_change(event: &PanelEvent) -> bool {
    matches!(
        event.event_type.as_str(),
        "config.views_changed" | "quota.policy_changed" | "quota.grant_changed"
    ) || matches!(
        event.event_type.as_str(),
        "node_quota_fused" | "node_quota_no_new" | "node_quota_restored" | "node.status_changed"
    ) && event
        .payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .is_some()
}

fn route_view_change(event: &PanelEvent) -> bool {
    matches!(
        event.event_type.as_str(),
        "route.changed" | "route_reactivated" | "route.stage_changed"
    )
}

fn created_route(event: &PanelEvent) -> Option<Uuid> {
    if event.event_type != "route.changed" || event.payload.get("action")? != "created" {
        return None;
    }
    event.payload.get("route_id")?.as_str()?.parse().ok()
}

impl Hub {
    async fn nodes_for_route_event(&self, event: &PanelEvent) -> Vec<Uuid> {
        let mut nodes: Vec<Uuid> = Vec::new();
        let push = |id: Uuid, nodes: &mut Vec<Uuid>| {
            if !nodes.contains(&id) {
                nodes.push(id);
            }
        };
        if let Some(route_id) = event
            .payload
            .get("route_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
        {
            if let Ok(ids) = self.snapshots.nodes_for_route(route_id).await {
                for id in ids {
                    push(id, &mut nodes);
                }
            }
            if let Some(cached) = self.route_nodes.get(&route_id) {
                for id in cached.iter() {
                    push(*id, &mut nodes);
                }
            }
        }
        if nodes.is_empty() {
            // Deleted route (or unresolvable id): every connected
            // agent re-checks via its baseline diff; hash equality
            // makes this a no-op for unaffected nodes.
            nodes = self.connected_nodes();
        }
        nodes
    }

    /// Project one `quota_alert` / `quota_exceeded` event into a
    /// `QuotaBudgetHint` for the route's nodes (see module docs).
    pub async fn handle_quota_event(&self, event: &PanelEvent) {
        let exceeded = event.event_type == "quota_exceeded";
        let Some(route_id) = event
            .payload
            .get("route_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            return;
        };
        let Ok(Some(user_id)) = self.hints.user_for_route(route_id).await else {
            return;
        };
        let used = event
            .payload
            .get("traffic_used_bytes")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let limit = event
            .payload
            .get("traffic_limit_bytes")
            .and_then(serde_json::Value::as_i64);
        let remaining = limit.map_or(0, |l| u64::try_from((l - used).max(0)).unwrap_or(0));
        let Ok(mode) = event
            .payload
            .get("cutoff_mode")
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()
        else {
            tracing::warn!(%route_id, "invalid quota cutoff event");
            return;
        };
        let cutoff_mode = super::snapshot_map::cutoff(mode);
        let budget_state = if exceeded {
            i32::from(relvo_proto::v1::QuotaBudgetState::HardFuse)
        } else {
            i32::from(relvo_proto::v1::QuotaBudgetState::SoftWarning)
        };
        let hint = QuotaBudgetHint {
            user_id: user_id.clone(),
            remaining_bytes: remaining,
            cutoff_mode,
            budget_state,
            version: self.next_hint_version(&user_id),
            issued_at_unix: now_unix(),
        };
        let nodes = self.nodes_for_route_event(event).await;
        if let Err(err) = self.send_quota_hint(hint, &nodes).await {
            tracing::warn!(route_id = %route_id, error = %err, "hub quota hint dispatch failed");
        }
    }

    /// Refresh every connected projection: a node's state may revoke its
    /// predecessor role on a different node. Unchanged hashes are no-ops.
    pub async fn handle_node_state_event(&self, event: &PanelEvent) {
        if global_view_change(event) {
            self.notify_routes_changed(&self.connected_nodes()).await;
        }
    }

    async fn dirty_nodes(&self, event: &PanelEvent) -> Vec<Uuid> {
        // A grant transition can suspend siblings on unrelated ingress nodes.
        // A route-only limit stays scoped to its own recipients.
        if global_view_change(event)
            || (event.event_type == "quota_exceeded"
                && event
                    .payload
                    .get("grant_exhausted")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true))
        {
            self.connected_nodes()
        } else {
            self.nodes_for_route_event(event).await
        }
    }

    /// Start the event-bus pump (idempotent): `route.changed`
    /// debounce fan-out + quota hint projection. Returns when the
    /// bus closes or the task is aborted via [`Hub::stop_pump`].
    pub async fn start_pump(self: &Arc<Self>) {
        let mut guard = self.pump_handle.lock().await;
        if guard.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let hub = self.clone();
        let rx = self.event_bus.subscribe();
        *guard = Some(tokio::spawn(async move {
            tokio::select! {
                () = hub.pump_loop(rx) => {},
                () = hub.refresh_grants(), if hub.snapshots.grants_enabled() => {},
            }
        }));
    }

    /// Check signed leases independently of route events. Never overlap
    /// sweeps or accumulate missed ticks. Bound database concurrency, drop
    /// map guards before awaiting, and share the normal per-node push lock.
    async fn refresh_grants(&self) {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            let nodes: Vec<_> = self
                .slots
                .iter()
                .filter(|slot| {
                    slot.refresh_grants
                        .load(std::sync::atomic::Ordering::Relaxed)
                })
                .map(|slot| *slot.key())
                .collect();
            futures_util::stream::iter(nodes)
                .for_each_concurrent(4, |node_id| async move {
                    if let Err(err) = self.push_snapshot_to(node_id).await {
                        tracing::warn!(%node_id, error = %err, "hub grant refresh failed");
                    }
                })
                .await;
        }
    }

    /// Abort the event pump (shutdown/tests).
    pub async fn stop_pump(&self) {
        if let Some(handle) = self.pump_handle.lock().await.take() {
            handle.abort();
        }
    }

    async fn pump_loop(&self, mut rx: tokio::sync::broadcast::Receiver<PanelEvent>) {
        // A rejected/full outgoing queue, failed snapshot read or missed producer
        // hint must not leave a connected peer on an old signed view indefinitely.
        let mut reconcile = tokio::time::interval(std::time::Duration::from_secs(60));
        reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        reconcile.tick().await;
        loop {
            let item = tokio::select! {
                item = rx.recv() => item,
                _ = reconcile.tick() => {
                    self.notify_routes_changed(&self.connected_nodes()).await;
                    continue;
                }
            };
            match item {
                Ok(event) if route_view_change(&event) || global_view_change(&event) => {
                    self.pump_debounce(&mut rx, event).await;
                }
                Ok(event)
                    if event.event_type == "quota_alert"
                        || event.event_type == "quota_exceeded" =>
                {
                    self.handle_quota_event(&event).await;
                    if event.event_type == "quota_exceeded" {
                        self.pump_debounce(&mut rx, event).await;
                    }
                }
                Ok(_) => {}
                Err(RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "hub event pump lagged; resyncing all connected");
                    let all = self.connected_nodes();
                    self.notify_routes_changed(&all).await;
                }
                Err(RecvError::Closed) => return,
            }
        }
    }

    /// Fixed-window debounce: collect `route.changed` node sets for
    /// `limits.debounce` from the first event, handling quota
    /// events inline, then push each dirty connected node once.
    /// A lag inside the window widens the dirty set to all
    /// connected nodes (resync).
    async fn pump_debounce(
        &self,
        rx: &mut tokio::sync::broadcast::Receiver<PanelEvent>,
        first: PanelEvent,
    ) {
        let deadline = Instant::now() + self.limits.debounce;
        // Only a single creation can duplicate an immediate listener push.
        // Any additional invalidation requires a fresh projection.
        let mut creation = created_route(&first);
        let mut dirty: HashSet<Uuid> = self.dirty_nodes(&first).await.into_iter().collect();
        // A continuously ready receiver can win even an expired timeout.
        // Check the original deadline before accepting another event.
        while Instant::now() < deadline {
            match timeout_at(deadline, rx.recv()).await {
                Ok(Ok(event)) if route_view_change(&event) || global_view_change(&event) => {
                    creation = None;
                    dirty.extend(self.dirty_nodes(&event).await);
                }
                Ok(Ok(event))
                    if event.event_type == "quota_alert"
                        || event.event_type == "quota_exceeded" =>
                {
                    self.handle_quota_event(&event).await;
                    if event.event_type == "quota_exceeded" {
                        creation = None;
                        dirty.extend(self.dirty_nodes(&event).await);
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(RecvError::Lagged(skipped))) => {
                    creation = None;
                    tracing::warn!(skipped, "hub debounce collector lagged; resyncing all");
                    dirty.extend(self.connected_nodes());
                }
                Ok(Err(RecvError::Closed)) | Err(_) => break,
            }
        }
        let nodes: Vec<Uuid> = dirty.into_iter().collect();
        self.notify_dirty(&nodes, creation).await;
    }
}
