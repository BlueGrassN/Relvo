//! The scheduler is rebuilt on each due tick. Keep only the last result on
//! the shared service, outside the database being backed up. Paths, URLs,
//! credentials and upstream errors are never part of this projection.

use crate::backup::{BackupService, events::BackupResult};
use crate::traits::{EventBus, PanelEvent};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const FAILURE_EVENT: &str = "scheduled_backup_failed";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = BackupDestination)]
pub enum Destination {
    Telegram,
    S3,
    Webdav,
}

impl Destination {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::S3 => "s3",
            Self::Webdav => "webdav",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BackupOutcome)]
pub enum Outcome {
    Completed,
    ConfigFailed,
    ExportFailed,
    DeliveryFailed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduledBackupStatus {
    pub finished_at_unix: i64,
    pub outcome: Outcome,
    pub pushed: Vec<Destination>,
    pub failed_sinks: Vec<Destination>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(
    tag = "stage",
    content = "sink",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum Failure {
    Configuration,
    Export,
    Delivery(Destination),
}

impl Failure {
    async fn notify(self, bus: Option<&dyn EventBus>, at: i64) {
        match self {
            Self::Configuration => tracing::warn!("scheduled backup configuration unavailable"),
            Self::Export => tracing::warn!("scheduled backup export failed"),
            Self::Delivery(sink) => {
                tracing::warn!(sink = sink.id(), "scheduled backup delivery failed");
            }
        }
        let Some(bus) = bus else { return };
        let event = PanelEvent {
            event_id: Uuid::new_v4(),
            event_type: FAILURE_EVENT.to_owned(),
            actor_id: None,
            payload: serde_json::json!(self),
            occurred_at_unix: at,
        };
        if bus.publish(event).await.is_err() {
            tracing::warn!("scheduled backup alert publication failed");
        }
    }
}

impl BackupService {
    #[must_use]
    pub fn last_scheduled_backup(&self) -> Option<ScheduledBackupStatus> {
        self.last_schedule.borrow().clone()
    }

    /// The daemon checks configuration every 30 seconds. Alert only once
    /// during a continuous outage and allow a new alert after recovery.
    pub async fn scheduler_config_failed(&self, bus: &dyn EventBus) {
        let at = chrono::Utc::now().timestamp();
        let status = ScheduledBackupStatus {
            finished_at_unix: at,
            outcome: Outcome::ConfigFailed,
            pushed: vec![],
            failed_sinks: vec![],
        };
        let previous = self.last_schedule.send_replace(Some(status.clone()));
        if !previous.is_some_and(|last| last.outcome == Outcome::ConfigFailed) {
            BackupResult::Scheduled { status }
                .record(&self.db, bus)
                .await;
            Failure::Configuration.notify(Some(bus), at).await;
        }
    }

    pub fn scheduler_config_recovered(&self) {
        self.last_schedule.send_if_modified(|last| {
            if last
                .as_ref()
                .is_some_and(|s| s.outcome == Outcome::ConfigFailed)
            {
                *last = None;
                return true;
            }
            false
        });
    }

    pub(super) async fn record_schedule(
        &self,
        bus: Option<&dyn EventBus>,
        result: Option<&super::SchedulerReport>,
    ) {
        let at = chrono::Utc::now().timestamp();
        let mut status = ScheduledBackupStatus {
            finished_at_unix: at,
            outcome: Outcome::ExportFailed,
            pushed: vec![],
            failed_sinks: vec![],
        };
        if let Some(report) = result {
            status.outcome = Outcome::Completed;
            for sink in [Destination::Telegram, Destination::S3, Destination::Webdav] {
                if report.failed_sinks.iter().any(|s| s == sink.id()) {
                    status.failed_sinks.push(sink);
                    status.outcome = Outcome::DeliveryFailed;
                } else if report.pushed.iter().any(|s| s == sink.id()) {
                    status.pushed.push(sink);
                }
            }
        }
        self.last_schedule.send_replace(Some(status.clone()));
        if let Some(bus) = bus {
            BackupResult::Scheduled {
                status: status.clone(),
            }
            .record(&self.db, bus)
            .await;
        }
        if result.is_none() {
            Failure::Export.notify(bus, at).await;
        }
        for sink in status.failed_sinks {
            Failure::Delivery(sink).notify(bus, at).await;
        }
    }
}
