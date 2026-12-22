//! Each offline page occupies one queue slot. It shares the normal writer
//! lock and shutdown drain but owns its own atomic database transaction.
use super::{
    BillingService, TrafficBatchAck,
    flush::{self, Parsed},
    periods,
    queue::PendingBatch,
    types::{self, IngestBatch},
};
use crate::error::{ApiError, ErrorCode};
use uuid::Uuid;

pub(super) async fn settle(
    svc: &BillingService,
    pending: Vec<PendingBatch>,
) -> Result<usize, ApiError> {
    let count = pending.len();
    let mut ordinary = Vec::new();
    let mut failure = None;
    for item in pending {
        if item.additional.is_empty() {
            ordinary.push(item);
            continue;
        }
        if !ordinary.is_empty()
            && let Err(e) = flush::settle(svc, std::mem::take(&mut ordinary)).await
        {
            failure = Some(e);
        }
        let result = page(
            svc,
            item.authed_node,
            std::iter::once(item.batch).chain(item.additional),
        )
        .await;
        if let Err(e) = &result
            && e.code == ErrorCode::InternalError
        {
            failure = Some(ApiError::new(e.code, e.message.clone()));
        }
        if item.reply.send(result).is_err() {
            tracing::debug!("billing caller disconnected before receiving replay receipt");
        }
    }
    if !ordinary.is_empty() {
        flush::settle(svc, ordinary).await?;
    }
    failure.map_or(Ok(count), Err)
}

async fn page(
    svc: &BillingService,
    node: Uuid,
    batches: impl Iterator<Item = IngestBatch>,
) -> Result<TrafficBatchAck, ApiError> {
    let mut parsed = Vec::new();
    for (idx, batch) in batches.enumerate() {
        types::validate_batch(node, &batch)?;
        let prepared = periods::prepare(&batch)?;
        parsed.push(Parsed {
            idx,
            batch,
            samples: prepared.samples,
            receipt: prepared.receipt,
        });
    }
    let mut outcomes = Vec::with_capacity(parsed.len());
    outcomes.resize_with(parsed.len(), || None);
    let events = flush::execute_flush(svc, &parsed, &mut outcomes, true).await?;
    svc.publish_events(&events).await;
    let mut receipts = outcomes
        .into_iter()
        .map(|outcome| outcome.unwrap_or_else(|| Err(ApiError::internal("incomplete replay"))));
    let mut ack = receipts
        .next()
        .ok_or_else(|| types::validation("empty replay"))??;
    for next in receipts {
        let next = next?;
        ack.accepted_items = ack
            .accepted_items
            .checked_add(next.accepted_items)
            .ok_or_else(|| types::validation("replay overflow"))?;
        ack.quota_near_limit |= next.quota_near_limit;
        ack.accelerated_rule_ids.extend(next.accelerated_rule_ids);
        if let Some(n) = next.remaining_bytes {
            ack.remaining_bytes = Some(ack.remaining_bytes.map_or(n, |old| old.min(n)));
        }
    }
    ack.accelerated_rule_ids.sort_unstable();
    ack.accelerated_rule_ids.dedup();
    Ok(ack)
}
