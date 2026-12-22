//! A closed projection, deliberately unable to carry an archive, credentials,
//! upstream error strings, filesystem paths, object names or URLs. All I/O to
//! destinations is finished before we open the short journal transaction.
use super::scheduler::status::{Destination, Outcome, ScheduledBackupStatus};
use crate::{
    error::ApiError,
    traits::{EventBus, PanelEvent},
};
use sea_orm::{DatabaseConnection, TransactionTrait};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const EVENT: &str = "backup.finished";

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupResult {
    Scheduled { status: ScheduledBackupStatus },
    Download { completed: bool },
    Push { sink: Destination, completed: bool },
}

impl BackupResult {
    #[must_use]
    pub fn succeeded(&self) -> bool {
        match self {
            Self::Scheduled { status } => {
                status.outcome == Outcome::Completed && status.failed_sinks.is_empty()
            }
            Self::Download { completed } | Self::Push { completed, .. } => *completed,
        }
    }

    pub(crate) async fn record(&self, db: &DatabaseConnection, bus: &dyn EventBus) {
        // A delivery may already have reached the destination. Do not
        // misreport it or re-send the archive when local journaling fails.
        if self.append(db, bus).await.is_err() {
            tracing::warn!("could not record backup outcome");
        }
    }

    async fn append(&self, db: &DatabaseConnection, bus: &dyn EventBus) -> Result<(), ApiError> {
        let event = PanelEvent {
            event_id: Uuid::new_v4(),
            event_type: EVENT.to_owned(),
            actor_id: None,
            occurred_at_unix: match self {
                Self::Scheduled { status } => status.finished_at_unix,
                _ => chrono::Utc::now().timestamp(),
            },
            payload: serde_json::json!(self),
        };
        let tx = db.begin().await?;
        bus.stage(&tx, &event).await?;
        tx.commit().await?;
        Ok(())
    }
}
