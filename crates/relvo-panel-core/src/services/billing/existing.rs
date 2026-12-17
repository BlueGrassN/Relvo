//! Stored-batch lookup for flush replay classification.

use std::collections::HashMap;

use sea_orm::{ColumnTrait, Condition, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::entity::traffic_batch;
use crate::error::{ApiError, ErrorCode};

use super::build::{BatchKey, DeferredDups};
use super::flush::{Outcome, Parsed, ack};
use super::meta;
use super::periods::Receipt;
use super::types::conflict;

fn pairs_condition<C: ColumnTrait>(keys: &[(Uuid, i64)], node: C, seq_id: C) -> Condition {
    let mut cond = Condition::any();
    for (node_id, seq) in keys {
        cond = cond.add(Condition::all().add(node.eq(*node_id)).add(seq_id.eq(*seq)));
    }
    cond
}

pub(super) async fn load_existing(
    txn: &sea_orm::DatabaseTransaction,
    keys: &[BatchKey],
) -> Result<HashMap<BatchKey, Receipt>, ApiError> {
    let mut found = HashMap::new();
    // Bound the OR-expression depth and number of parameters on SQLite.
    for chunk in keys.chunks(300) {
        let batches = traffic_batch::Entity::find()
            .filter(pairs_condition(
                chunk,
                traffic_batch::Column::NodeId,
                traffic_batch::Column::SeqId,
            ))
            .all(txn)
            .await?;
        for batch in batches {
            let receipt = batch
                .period_receipt_v1
                .try_into()
                .map_err(|_| ApiError::internal("invalid stored billing receipt"))?;
            found.insert((batch.node_id, batch.seq_id), receipt);
        }
    }
    Ok(found)
}

pub(super) struct Classified<'a> {
    pub(super) candidates: Vec<&'a Parsed>,
    pub(super) deferred: DeferredDups,
    pub(super) primary_by_key: HashMap<BatchKey, usize>,
}

/// Per-batch classification against loaded node metadata and stored
/// batches: bad/unknown node, intra-flush duplicate (deferred),
/// stored replay/conflict, watermark ack-drop, or candidate.
pub(super) fn classify_parsed<'a>(
    parsed: &'a [Parsed],
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    bad_nodes: &meta::BadMetaMap,
    existing: &HashMap<BatchKey, Receipt>,
    outcomes: &mut [Outcome],
) -> Classified<'a> {
    let mut overlay: HashMap<BatchKey, Receipt> = HashMap::new();
    let mut primary_by_key: HashMap<BatchKey, usize> = HashMap::new();
    let mut deferred: DeferredDups = HashMap::new();
    let mut candidates: Vec<&Parsed> = Vec::new();
    for p in parsed {
        let key = (p.batch.node_id, p.batch.seq_id);
        if let Some((code, message)) = bad_nodes.get(&p.batch.node_id) {
            outcomes[p.idx] = Some(Err(ApiError::new(*code, message.clone())));
            continue;
        }
        if !nodes.contains_key(&p.batch.node_id) {
            outcomes[p.idx] = Some(Err(ApiError::new(
                ErrorCode::NotFound,
                "reporting node not found",
            )));
            continue;
        }
        if let Some(prev) = overlay.get(&key) {
            if *prev == p.receipt {
                // Deferred duplicate: settled with the primary's
                // final outcome in resolve_deferred_dups (caller).
                let items = u32::try_from(p.batch.items.len()).unwrap_or(u32::MAX);
                deferred
                    .entry(key)
                    .or_default()
                    .push((p.idx, p.batch.seq_id, items));
            } else {
                outcomes[p.idx] = Some(Err(conflict(
                    "seq_id reused with different items in same flush",
                )));
            }
            continue;
        }
        if let Some(stored) = existing.get(&key) {
            outcomes[p.idx] = Some(if *stored == p.receipt {
                ack(&p.batch)
            } else {
                Err(conflict("seq_id reused with different items"))
            });
            continue;
        }
        if p.batch.seq_id <= nodes[&p.batch.node_id].min_retained_seq_id {
            outcomes[p.idx] = Some(ack(&p.batch));
            continue;
        }
        overlay.insert(key, p.receipt);
        primary_by_key.insert(key, p.idx);
        candidates.push(p);
    }
    Classified {
        candidates,
        deferred,
        primary_by_key,
    }
}
