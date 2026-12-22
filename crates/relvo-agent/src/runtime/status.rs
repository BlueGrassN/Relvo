//! Wire projection for already reconciled rules. The retained queue must
//! never keep a signed snapshot, target, listener, or runtime alive.
use relvo_proto::v1::{ErrorDetail, RouteNodeStatusReport, SyncState};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

use super::{AgentRuntime, CompileStatus, RuleCompileOutcome};

/// The typed ID and row version stay available for receiver verification
/// without allocating strings and parsing them back for every retained row.
pub(crate) struct DeltaReports {
    pub(crate) rows: Vec<RuleCompileOutcome>,
    pub(crate) formatter: ReportFormatter,
}

pub(crate) struct ReportFormatter {
    node_id: String,
    now: i64,
    conflicts: HashSet<Uuid>,
}

impl DeltaReports {
    pub(crate) fn new(
        node: Uuid,
        now: i64,
        rows: Vec<RuleCompileOutcome>,
        conflicts: HashSet<Uuid>,
    ) -> Self {
        Self {
            rows,
            formatter: ReportFormatter {
                node_id: node.to_string(),
                now,
                conflicts,
            },
        }
    }
}

impl ReportFormatter {
    pub(crate) fn status(&self, outcome: &RuleCompileOutcome) -> RouteNodeStatusReport {
        project(&self.node_id, outcome, self.now, Some(&self.conflicts))
    }
}

impl AgentRuntime {
    pub(super) fn status_reports(
        &self,
        outcomes: &[RuleCompileOutcome],
        now: i64,
        bind_conflicts: Option<&HashSet<Uuid>>,
    ) -> Vec<RouteNodeStatusReport> {
        let node_id = self.config.node_id.to_string();
        outcomes
            .iter()
            .map(|outcome| project(&node_id, outcome, now, bind_conflicts))
            .collect()
    }
}

fn project(
    node_id: &str,
    outcome: &RuleCompileOutcome,
    now: i64,
    bind_conflicts: Option<&HashSet<Uuid>>,
) -> RouteNodeStatusReport {
    let (sync_state, error) = match &outcome.status {
        CompileStatus::Applied => (SyncState::Applied, None),
        CompileStatus::SkippedInactive => (
            SyncState::Pending,
            Some(ErrorDetail {
                code: "inactive".into(),
                message: "rule lifecycle is not active".into(),
                ..Default::default()
            }),
        ),
        CompileStatus::Failed(message) => (
            SyncState::Failed,
            Some(ErrorDetail {
                code: "apply_failed".into(),
                message: message.clone(),
                // Only a fresh bind attempt can authorize a port
                // retry. Never infer the cause from error text.
                params: if bind_conflicts.is_some_and(|ids| ids.contains(&outcome.rule_id)) {
                    [("io_kind".to_owned(), "AddrInUse".to_owned())].into()
                } else {
                    HashMap::new()
                },
            }),
        ),
    };
    RouteNodeStatusReport {
        node_id: node_id.to_owned(),
        rule_id: outcome.rule_id.to_string(),
        version: outcome.version,
        sync_state: i32::from(sync_state),
        actual_listen_port: outcome.actual_listen_port,
        error,
        reported_at_unix: now,
    }
}
