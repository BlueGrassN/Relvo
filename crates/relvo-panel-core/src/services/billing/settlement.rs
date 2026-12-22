//! Optional transaction-bound pricing. Authenticate and deduplicate before
//! the hook, then use its charges for all ordinary counters and rollups.
//! A rejected candidate rolls back its savepoint, including any hook writes.
use sea_orm::DatabaseTransaction;
use uuid::Uuid;

use super::{apply::DeltaRow, build::Accepted, retirement::Ledger, types::validation};
use crate::{error::ApiError, services::rate_calculator::BillingDirection, traits::PanelEvent};

#[derive(Clone, Debug)]
pub struct MeteredCharge {
    pub workspace_id: Uuid,
    pub external_ref: Option<String>,
    pub group_id: Option<Uuid>,
    pub at_unix: i64,
    pub base_from_unix: i64,
    pub base_until_unix: i64,
    pub direction: BillingDirection,
    /// The physical meter is independent of payload pricing. Keep the
    /// actual delta, including intra-hour NIC maxima, with its original basis.
    pub node_direction: crate::dto::enums::NodeBillingDirection,
    pub counted_bytes: i64,
    pub row: DeltaRow,
}

pub struct PostedCharge {
    pub record_id: Uuid,
    pub billed_bytes: i64,
}

/// Physical bytes for the node's current local billing period only.
pub struct NodeUsage {
    pub node_id: Uuid,
    pub total_bytes: i64,
    pub before_bytes: i128,
    pub after_bytes: i128,
}

pub struct GrantAllocation {
    pub record_id: Uuid,
    /// Order is significant. The amounts come directly from the waterfall.
    pub grants: Vec<(Uuid, i64)>,
    pub unallocated: i64,
}

/// Entries that depend on quota allocation. Flush once after the waterfall
/// in the same transaction instead of reading back and rewriting each entry.
#[async_trait::async_trait]
pub trait PendingEntries: Send + Sync {
    async fn persist(
        self: Box<Self>,
        tx: &DatabaseTransaction,
        allocations: &mut std::collections::HashMap<Uuid, &GrantAllocation>,
    ) -> Result<(), ApiError>;
}

pub struct Priced {
    pub charges: Vec<PostedCharge>,
    pub entries: Box<dyn PendingEntries>,
}

pub(super) async fn persist(
    tx: &DatabaseTransaction,
    entries: Vec<Box<dyn PendingEntries>>,
    grants: &[GrantAllocation],
) -> Result<(), ApiError> {
    let mut remaining = grants
        .iter()
        .map(|g| (g.record_id, g))
        .collect::<std::collections::HashMap<_, _>>();
    if remaining.len() != grants.len() {
        return Err(ApiError::internal("duplicate allocation"));
    }
    for group in entries {
        group.persist(tx, &mut remaining).await?;
    }
    if !remaining.is_empty() {
        return Err(ApiError::internal("missing allocation record"));
    }
    Ok(())
}

#[async_trait::async_trait]
pub trait Settlement: Send + Sync {
    /// Safe to combine unsent reports while retaining each timestamp.
    fn cumulative_accounting(&self) -> bool {
        false
    }

    /// One callback per newly committed batch. Never invoked for a
    /// duplicate, a rejected batch or a rolled-back transaction.
    fn committed(&self, _node_id: Uuid, _rows: &[DeltaRow]) {}

    /// The same number of results, in input order. A hook must never
    /// publish external effects before the enclosing transaction commits.
    async fn price(
        &self,
        txn: &DatabaseTransaction,
        samples: &[MeteredCharge],
    ) -> Result<Priced, ApiError>;

    async fn finish(
        &self,
        txn: &DatabaseTransaction,
        balances: &[super::WorkspaceUsage],
        nodes: &[NodeUsage],
        events: &[PanelEvent],
    ) -> Result<(), ApiError>;
}

pub(super) async fn price(
    hook: &dyn Settlement,
    txn: &DatabaseTransaction,
    routes: &Ledger,
    accepted: &mut [Accepted],
) -> Result<Option<Box<dyn PendingEntries>>, ApiError> {
    let samples = accepted
        .iter()
        .flat_map(|batch| &batch.deltas)
        .map(|d| {
            let period = routes.period(&d.row.route_id, d.period_hour_unix)?;
            Ok(MeteredCharge {
                workspace_id: routes.workspace_id(&d.row.route_id)?,
                external_ref: period.external_ref.map(str::to_owned),
                group_id: routes.reporting_group(
                    d.row.route_id,
                    d.row.node_id,
                    &d.row.leg_role,
                    d.period_hour_unix,
                ),
                direction: period.terms.billing_direction,
                base_from_unix: period.start,
                base_until_unix: period.end,
                at_unix: d.period_hour_unix,
                node_direction: d.node_direction,
                counted_bytes: d.counted,
                row: d.row.clone(),
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    if samples.is_empty() {
        return Ok(None);
    }
    let Priced {
        charges: posted,
        entries,
    } = hook.price(txn, &samples).await?;
    if posted.len() != samples.len() {
        return Err(ApiError::internal("incomplete settlement"));
    }
    for (d, charge) in accepted.iter_mut().flat_map(|b| &mut b.deltas).zip(posted) {
        if charge.billed_bytes < 0 || (d.row.leg_role != "ingress" && charge.billed_bytes != 0) {
            return Err(validation("invalid settlement amount"));
        }
        d.record_id = Some(charge.record_id);
        d.row.billed_bytes = charge.billed_bytes;
    }
    for batch in accepted {
        recalculate_audits(batch)?;
    }
    Ok(Some(entries))
}

fn recalculate_audits(batch: &mut Accepted) -> Result<(), ApiError> {
    let mut audits = batch.audit_rows.iter_mut();
    // Both collections are ordered by (route, leg). Recompute the audit
    // amounts without recalculating any of the arrival-time allocations.
    for row in batch
        .deltas
        .chunk_by(|a, b| a.row.route_id == b.row.route_id && a.row.leg_role == b.row.leg_role)
    {
        let audit = audits
            .next()
            .ok_or_else(|| ApiError::internal("missing settlement audit"))?;
        audit.billed_bytes = 0;
        for d in row {
            super::build::add_checked(&mut audit.billed_bytes, d.row.billed_bytes)?;
        }
    }
    Ok(())
}
