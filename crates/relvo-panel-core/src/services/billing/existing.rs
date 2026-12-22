//! Stored-batch lookup for flush replay classification.

use std::collections::{BTreeSet, HashMap, HashSet};

use sea_orm::{ColumnTrait, Condition, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use crate::entity::traffic_batch::{Column as B, Entity as Batches};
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
    let receipt = |bytes: Vec<u8>| -> Result<Receipt, ApiError> {
        bytes
            .try_into()
            .map_err(|_| ApiError::internal("invalid stored billing receipt"))
    };
    if let Some(&(id, first)) = keys.first()
        && keys.iter().all(|(node, _)| *node == id)
    {
        // Never load quarantined payloads to check a digest. An ordered
        // run occupies a single exact PK range. Never bridge a gap, even
        // if both endpoints happen to be in the same page.
        let select = || {
            Batches::find()
                .select_only()
                .column(B::SeqId)
                .column(B::PeriodReceiptV1)
                .filter(B::NodeId.eq(id))
        };
        if keys
            .windows(2)
            .all(|w| w[0].1.checked_add(1) == Some(w[1].1))
        {
            let last = keys[keys.len() - 1].1;
            for (seq, bytes) in select()
                .filter(B::SeqId.between(first, last))
                .into_tuple::<(i64, Vec<u8>)>()
                .all(txn)
                .await?
            {
                found.insert((id, seq), receipt(bytes)?);
            }
        } else {
            for chunk in keys.chunks(800) {
                for (seq, bytes) in select()
                    .filter(B::SeqId.is_in(chunk.iter().map(|(_, s)| *s)))
                    .into_tuple::<(i64, Vec<u8>)>()
                    .all(txn)
                    .await?
                {
                    found.insert((id, seq), receipt(bytes)?);
                }
            }
        }
        return Ok(found);
    }
    // Bound the OR-expression depth and number of parameters on SQLite.
    for chunk in keys.chunks(300) {
        let batches = Batches::find()
            .select_only()
            .column(B::NodeId)
            .column(B::SeqId)
            .column(B::PeriodReceiptV1)
            .filter(pairs_condition(chunk, B::NodeId, B::SeqId))
            .into_tuple::<(Uuid, i64, Vec<u8>)>()
            .all(txn)
            .await?;
        for (node, seq, bytes) in batches {
            found.insert((node, seq), receipt(bytes)?);
        }
    }
    Ok(found)
}

pub(super) struct Classified<'a> {
    pub(super) candidates: Vec<&'a Parsed>,
    pub(super) deferred: DeferredDups,
    pub(super) primary_by_key: HashMap<BatchKey, usize>,
}

/// Only look for gaps below a watermark, after exact stored receipts.
/// Healthy live traffic adds no queries. Ingest and expiry both hold the
/// same node lock until receipt, usage and gap changes become durable.
pub(super) async fn unconfirmed(
    txn: &sea_orm::DatabaseTransaction,
    keys: &[BatchKey],
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    existing: &mut HashMap<BatchKey, Receipt>,
) -> Result<HashSet<BatchKey>, ApiError> {
    use crate::services::rollup::prune::receipts;
    let mut older: HashMap<Uuid, BTreeSet<i64>> = HashMap::new();
    for &(id, seq) in keys {
        if nodes.get(&id).is_some_and(|n| seq <= n.min_retained_seq_id)
            && !existing.contains_key(&(id, seq))
        {
            older.entry(id).or_default().insert(seq);
        }
    }
    let mut found = HashSet::new();
    for (id, mut seqs) in older {
        super::segments::load(txn, id, &seqs, existing).await?;
        seqs.retain(|s| !existing.contains_key(&(id, *s)));
        let sorted = seqs.iter().copied().collect::<Vec<_>>();
        for chunk in receipts::slices(&sorted) {
            for gap in receipts::gaps(txn, id, chunk).await? {
                let covered = seqs.range(gap.first_seq_id..=gap.last_seq_id);
                found.extend(covered.map(|&seq| (id, seq)));
            }
        }
    }
    Ok(found)
}

/// Per-batch classification against loaded node metadata and stored
/// batches: bad/unknown node, intra-flush duplicate (deferred),
/// stored replay/conflict, watermark ack-drop, or candidate.
pub(super) fn classify_parsed<'a>(
    parsed: &'a [Parsed],
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    bad_nodes: &meta::BadMetaMap,
    existing: &HashMap<BatchKey, Receipt>,
    unconfirmed: &HashSet<BatchKey>,
    outcomes: &mut [Outcome],
) -> Classified<'a> {
    let mut overlay: HashMap<BatchKey, Receipt> = HashMap::new();
    let mut primary_by_key: HashMap<BatchKey, usize> = HashMap::new();
    let mut deferred: DeferredDups = HashMap::new();
    let mut candidates = Vec::with_capacity(parsed.len());
    // Ordered runs have no intra-flush duplicates, even when sparse.
    // Check the invariant here so an ordinary microbatch still gets
    // conflict detection and its duplicates mirror the primary outcome.
    let unique = parsed.windows(2).all(|pair| {
        let a = &pair[0].batch;
        let b = &pair[1].batch;
        a.node_id == b.node_id && a.seq_id < b.seq_id
    });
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
        if !unique && let Some(prev) = overlay.get(&key) {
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
        if p.batch.seq_id <= nodes[&p.batch.node_id].min_retained_seq_id
            && !unconfirmed.contains(&key)
        {
            outcomes[p.idx] = Some(ack(&p.batch));
            continue;
        }
        if !unique {
            overlay.insert(key, p.receipt);
            primary_by_key.insert(key, p.idx);
        }
        candidates.push(p);
    }
    Classified {
        candidates,
        deferred,
        primary_by_key,
    }
}
