//! Already-priced entries use the same workspace locks, closed periods
//! and waterfall as metered routes. There is no second route counter.
use super::super::{WorkspaceUsage, settlement::GrantAllocation};
use super::{
    ApiError, DateTime, HashSet, LockedGrants, PanelEvent, Utc, Uuid, event, persist_grant_updates,
    prepare_grants, validation, waterfall,
};
use sea_orm::DatabaseTransaction;

pub struct PricedUsage {
    pub record_id: Uuid,
    pub at: DateTime<Utc>,
    pub bytes: i64,
}
#[derive(Default)]
pub struct AllocationBatch {
    pub parts: Vec<GrantAllocation>,
    pub balances: Vec<WorkspaceUsage>,
    pub events: Vec<PanelEvent>,
}

/// The caller must claim each record ID exactly once in this transaction,
/// persist the returned allocations and publish events only after commit.
pub async fn allocate_priced_usage(
    tx: &DatabaseTransaction,
    workspace: Uuid,
    charges: &mut [PricedUsage],
) -> Result<AllocationBatch, ApiError> {
    let mut batch = AllocationBatch::default();
    if charges.is_empty() {
        return Ok(batch);
    }
    let mut seen = HashSet::new();
    if workspace.is_nil()
        || charges
            .iter()
            .any(|item| item.bytes < 0 || item.record_id.is_nil() || !seen.insert(item.record_id))
    {
        return Err(validation("invalid usage settlement entry"));
    }
    charges.sort_unstable_by_key(|item| (item.at, item.record_id));
    let now = Utc::now();
    let ids = HashSet::from([workspace]);
    let locked = LockedGrants::for_workspaces(tx, &ids).await?;
    let mut context = prepare_grants(
        tx,
        &locked,
        &ids,
        now,
        charges[0].at.timestamp(),
        &mut batch.events,
    )
    .await?;
    let mut refresh = false;
    for item in charges {
        let mut grants = Vec::new();
        if let Some(rows) = context.grants_by_workspace.get_mut(&workspace) {
            if item.at > now
                && rows
                    .iter()
                    .any(|g| g.reset_at.is_some_and(|end| end <= item.at))
            {
                return Err(validation("usage crosses a pending reset"));
            }
            let changed = context
                .history
                .allocate(rows, item.at, item.bytes, &mut grants)?;
            let live = &rows[waterfall::expired_prefix(rows, item.at)..];
            refresh |= changed && waterfall::remaining_capacity(live) == 0;
        }
        let unallocated = item.bytes - grants.iter().map(|(_, bytes)| *bytes).sum::<i64>();
        batch.parts.push(GrantAllocation {
            record_id: item.record_id,
            grants,
            unallocated,
        });
    }
    context.history.persist(tx).await?;
    persist_grant_updates(tx, &context).await?;
    batch.balances = context.observe_usage(&locked, now);
    if refresh {
        batch
            .events
            .push(event("config.views_changed", serde_json::json!({}), now));
    }
    Ok(batch)
}
