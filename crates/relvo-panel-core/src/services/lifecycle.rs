//! Route/node lifecycle service: expiry sweep,
//! quota-counter resets, and the node monthly-traffic fuse.
//! Quota-exceeded transitions caused by ingest live in
//! `billing::flush`; this service owns the time-driven sweep and
//! shares node-fuse evaluation with it (`sweep`).
//!
//! Alert-threshold crossing (`traffic_alert_pct`) is evaluated at
//! ingest time in `billing` (it needs before/after counters in the
//! ingest transaction) and emitted as a `PanelEvent` through the
//! injected `EventBus` when one is configured. The hub handles
//! wire delivery (`QuotaBudgetHint`). Actual cutoff enforcement
//! (`hard_cut`/`graceful_drain`) is agent/core behaviour — this
//! service only records `lifecycle_state` and emits the seam event
//! carrying the effective cutoff mode.

mod notices;
pub mod period;
pub mod reactivate;
pub(crate) mod rollover;
pub mod sweep;

pub use period::advance_reset_at;
pub use sweep::{NodeFuseOutcome, SweepReport, evaluate_node_fuse, period_counted_bytes};

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use sea_orm::{DatabaseConnection, DbBackend, DbErr, EntityTrait, RuntimeErr, TransactionTrait};
use uuid::Uuid;

use crate::entity::route;
use crate::error::ApiError;
use crate::state::RuleBillingMeta;
use crate::traits::{EventBus, PanelEvent};

#[derive(Clone)]
pub struct LifecycleService {
    db: DatabaseConnection,
    event_bus: Option<Arc<dyn EventBus>>,
    gate: Option<Arc<dyn crate::services::route::RouteActivationGate>>,
    flow: Option<Arc<dyn crate::hub::flow::FlowCoordinator>>,
    rule_cache: Option<Arc<DashMap<Uuid, RuleBillingMeta>>>,
}

impl LifecycleService {
    #[must_use]
    pub fn from_state(state: &crate::state::AppState) -> Self {
        Self {
            db: state.db.clone(),
            event_bus: Some(state.event_bus.clone()),
            gate: state.route_activation_gate.clone(),
            flow: state.flow_coordinator.clone(),
            rule_cache: Some(state.rule_billing_cache.clone()),
        }
    }

    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            event_bus: None,
            gate: None,
            flow: None,
            rule_cache: None,
        }
    }

    #[must_use]
    pub fn with_event_bus(db: DatabaseConnection, event_bus: Option<Arc<dyn EventBus>>) -> Self {
        Self {
            db,
            event_bus,
            gate: None,
            flow: None,
            rule_cache: None,
        }
    }

    /// Attach the shared rule-billing cache so each sweep evicts any
    /// remaining entries for deleted routes.
    #[must_use]
    pub fn with_rule_cache(mut self, cache: Arc<DashMap<Uuid, RuleBillingMeta>>) -> Self {
        self.rule_cache = Some(cache);
        self
    }

    /// Publish collected events best-effort (the hub seam): a bus
    /// failure never rolls back already-committed state.
    pub async fn publish_events(&self, events: &[PanelEvent]) {
        if let Some(bus) = &self.event_bus {
            for event in events {
                if let Err(err) = bus.publish(event.clone()).await {
                    tracing::warn!(event_type = %event.event_type, error = %err, "lifecycle event publish failed");
                }
            }
        }
    }

    /// Expiry + resets + node fuse as of injected `now`.
    pub async fn run_sweep(&self, now: DateTime<Utc>) -> Result<SweepReport, ApiError> {
        // A ledger flush and an overdue grant reset can reach the same
        // route and grant in opposite order. Only replay a rolled-back
        // transaction, with fresh snapshots and no events from the old one.
        let mut retries = 0;
        let (report, mut events) = loop {
            let txn = self.db.begin().await?;
            let mut events = Vec::new();
            match sweep::sweep_db(
                &txn,
                now,
                &mut events,
                self.gate.as_deref(),
                self.flow.as_deref(),
            )
            .await
            {
                Ok(report) => {
                    if let Some(bus) = &self.event_bus {
                        for event in &events {
                            bus.stage(&txn, event).await?;
                        }
                        let notices = notices::collect(&txn, now).await?;
                        for event in &notices {
                            bus.stage(&txn, event).await?;
                        }
                        events.extend(notices);
                        events.extend(bus.due_notices(&txn, now).await?);
                    }
                    txn.commit().await?;
                    break (report, events);
                }
                Err(err)
                    if self.db.get_database_backend() == DbBackend::Postgres
                        && retries < 2
                        && retryable(&err) =>
                {
                    txn.rollback().await?;
                    retries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(10 * retries)).await;
                }
                Err(err) => return Err(err.into()),
            }
        };
        if let Some(cache) = &self.rule_cache {
            let live: HashSet<Uuid> = route::Entity::find()
                .all(&self.db)
                .await
                .map_err(ApiError::from)?
                .into_iter()
                .map(|r| r.id)
                .collect();
            cache.retain(|route_id, _| live.contains(route_id));
        }
        if report.routes_expired > 0 {
            events.push(sweep::panel_event(
                "routes_expired",
                serde_json::json!({"count": report.routes_expired}),
                now,
            ));
            // Expiry changes signed receive authorities, even without an
            // administrator writing the route or a connected ingress.
            events.push(sweep::panel_event(
                "config.views_changed",
                serde_json::json!({}),
                now,
            ));
        }
        self.publish_events(&events).await;
        Ok(report)
    }
}

fn retryable(err: &DbErr) -> bool {
    let (DbErr::Query(RuntimeErr::SqlxError(source)) | DbErr::Exec(RuntimeErr::SqlxError(source))) =
        err
    else {
        return false;
    };
    matches!(
        source
            .as_database_error()
            .and_then(sea_orm::sqlx::error::DatabaseError::code)
            .as_deref(),
        Some("40P01" | "40001")
    )
}
