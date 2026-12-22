//! Check the whole generation at publication. Delay only the wire conversion
//! of retained rows so that a superseding ticket can drop them as a block.
use std::collections::{BTreeSet, HashSet};

use relvo_proto::v1::RouteNodeStatusReport;
use uuid::Uuid;

use crate::runtime::{CompileStatus, DeltaReports, RuleCompileOutcome};
use crate::snapshot::Snapshot;

use super::{RecoveryReports, receiver_id_ready, unavailable};

impl RecoveryReports {
    pub(in crate::supervisor) fn for_delta<F: Fn(&str) -> bool>(
        &mut self,
        generation: &Snapshot,
        delta: DeltaReports,
        touched: &BTreeSet<Uuid>,
        serving: F,
    ) -> (
        Vec<RouteNodeStatusReport>,
        impl ExactSizeIterator<Item = RouteNodeStatusReport> + Send + 'static,
    ) {
        self.pending.clear();
        let DeltaReports {
            mut rows,
            formatter,
        } = delta;
        let mut blocked = HashSet::new();
        let mut rules = generation.rules.iter();
        for row in &rows {
            let ordered = rules.next();
            if row.status == CompileStatus::Applied
                && !receiver_id_ready(generation, row.rule_id, row.version, ordered, &serving)
            {
                self.pending.push(formatter.status(row));
                blocked.insert(row.rule_id);
            }
        }

        // No generation, targets, listeners or borrowed runtime state enter
        // the socket queue. Only metadata verified above is retained.
        let project = move |row: RuleCompileOutcome| {
            let mut status = formatter.status(&row);
            if blocked.contains(&row.rule_id) {
                unavailable(&mut status);
            }
            status
        };
        let changed = rows
            .extract_if(.., |row| touched.contains(&row.rule_id))
            .map(&project)
            .collect();
        (changed, rows.into_iter().map(project))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::v1::{HopSpec, RuleSpec, SyncState, TunnelAssignment, TunnelRole};

    fn generation() -> Snapshot {
        let mut generation = Snapshot {
            cluster_epoch: "current".into(),
            config_version: 3,
            snapshot_hash: [4; 32],
            issued_at_unix: 7,
            rules: (1..=10_000)
                .map(|i| {
                    let key = Uuid::from_u128(i);
                    (
                        key,
                        RuleSpec {
                            rule_id: key.to_string(),
                            version: 3,
                            ..Default::default()
                        },
                    )
                })
                .collect(),
            egress: std::collections::BTreeMap::new(),
        };
        for index in [2, 9_999] {
            let receiver = generation.rules.get_mut(&Uuid::from_u128(index)).unwrap();
            receiver.hops.push(HopSpec {
                scheme: "tls".to_string(),
                ..Default::default()
            });
            receiver.tunnel_assignment = Some(TunnelAssignment {
                role: TunnelRole::Egress.into(),
                hop_index: Some(0),
                ..Default::default()
            });
        }
        generation
    }

    fn outcomes(generation: &Snapshot) -> DeltaReports {
        let mut rows = generation
            .rules
            .keys()
            .map(|id| RuleCompileOutcome {
                rule_id: *id,
                version: 3,
                actual_listen_port: 2020,
                status: CompileStatus::Applied,
            })
            .collect::<Vec<_>>();
        rows[0].status = CompileStatus::Failed("engine bind failure".into());
        rows[0].actual_listen_port = 0;
        rows[2].status = CompileStatus::SkippedInactive;
        rows[2].actual_listen_port = 0;
        rows[3].version = 2;
        DeltaReports::new(Uuid::from_u128(12), 15, rows, [Uuid::from_u128(1)].into())
    }

    #[test]
    fn compact_delta_preserves_all_errors_recovery_and_versions() {
        let view = generation();
        let mut delta = outcomes(&view);
        let touched: BTreeSet<_> = [9_999, 10_000, 10_001].map(Uuid::from_u128).into();
        // A reduced or reordered input must still be checked by exact ID.
        delta.rows.swap(1, 9_999);
        let mut reference = RecoveryReports::default();
        let rows = delta
            .rows
            .iter()
            .map(|r| delta.formatter.status(r))
            .collect();
        let mut expected = reference.for_report(&view, rows, |_| false);
        let changed: Vec<_> = expected
            .extract_if(.., |r| {
                touched.contains(&Uuid::parse_str(&r.rule_id).unwrap())
            })
            .collect();
        let mut recovery = RecoveryReports::default();
        let verify = std::cell::Cell::new(0);
        let (priority, retained) = recovery.for_delta(&view, delta, &touched, |scheme| {
            assert_eq!(scheme, "tls");
            verify.set(verify.get() + 1);
            false
        });
        assert_eq!(verify.get(), 2);
        assert_eq!(recovery.pending, reference.pending);
        assert_eq!(priority, changed);
        assert_eq!(priority.len(), 2);
        assert_eq!(priority[0].sync_state, i32::from(SyncState::Applied));
        assert_eq!(priority[1].sync_state, i32::from(SyncState::Failed));
        assert_eq!(retained.len(), 9_998);
        assert_eq!(
            expected[0].error.as_ref().unwrap().params["io_kind"],
            "AddrInUse"
        );
        assert_eq!(expected[1].sync_state, i32::from(SyncState::Pending));
        assert_eq!(expected[2].sync_state, i32::from(SyncState::Failed));
        assert_eq!(expected[2].version, 2);
        assert_eq!(expected[2].actual_listen_port, 0);
        drop(view);
        assert!(retained.eq(expected));
    }
}
