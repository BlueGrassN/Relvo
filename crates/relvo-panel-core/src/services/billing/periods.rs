//! Hash explicit sample times and counters. Billing rounds once per
//! route, leg and UTC hour, even if the WAL spans several hours.
use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::ApiError;

use super::types::{IngestBatch, IngestItem, validation};

type DeltaSignature = (i64, i64, i64, i64, i64);

pub(super) type Receipt = [u8; 32];

pub(super) struct Prepared {
    pub samples: Vec<IngestItem>,
    pub receipt: Receipt,
}

fn add(a: &mut DeltaSignature, b: DeltaSignature) -> Result<(), ApiError> {
    for (slot, n, field) in [
        (&mut a.0, b.0, "raw_in_bytes"),
        (&mut a.1, b.1, "raw_out_bytes"),
        (&mut a.2, b.2, "wire_rx_bytes"),
        (&mut a.3, b.3, "wire_tx_bytes"),
        (&mut a.4, b.4, "diag_bytes"),
    ] {
        *slot = slot
            .checked_add(n)
            .ok_or_else(|| validation(format!("{field} sum overflow")))?;
    }
    Ok(())
}

pub(super) fn prepare(batch: &IngestBatch) -> Result<Prepared, ApiError> {
    let samples = canonical(&batch.items)?;
    // v1 framing: sorted key order (UUID bytes, ER leg, effective event seconds);
    // fixed width UUID, NUL-terminated validated ASCII leg, six signed BE i64s.
    // Item ordering or splitting a delta at the same instant cannot change it.
    let mut hash = Sha256::new();
    hash.update(b"relvo:billing:period-receipt:v1\0");
    for sample in &samples {
        hash.update(sample.route_id.as_bytes());
        hash.update(sample.leg_role.as_bytes());
        hash.update([0]);
        for v in [
            sample.period_hour_unix,
            sample.raw_in_bytes,
            sample.raw_out_bytes,
            sample.wire_rx_bytes,
            sample.wire_tx_bytes,
            sample.diag_bytes,
        ] {
            hash.update(v.to_be_bytes());
        }
    }
    Ok(Prepared {
        samples,
        receipt: hash.finalize().into(),
    })
}

fn canonical(items: &[IngestItem]) -> Result<Vec<IngestItem>, ApiError> {
    // A single validated sample is already canonical. Avoid allocating
    // two ordered maps for each report on a long recovery stream.
    if items.len() <= 1 {
        return Ok(items.to_vec());
    }
    let mut timed = BTreeMap::<(Uuid, String, i64), DeltaSignature>::new();
    for i in items {
        let ts = i.period_hour_unix;
        let entry = timed
            .entry((i.route_id, i.leg_role.clone(), ts))
            .or_default();
        add(
            entry,
            (
                i.raw_in_bytes,
                i.raw_out_bytes,
                i.wire_rx_bytes,
                i.wire_tx_bytes,
                i.diag_bytes,
            ),
        )?;
    }

    let mut samples = Vec::with_capacity(timed.len());
    let mut totals = BTreeMap::new();
    for ((route, leg, ts), counters) in timed {
        // Also bound the combined raw ER delta columns, not just each bucket.
        add(totals.entry((route, leg.clone())).or_default(), counters)?;
        samples.push(IngestItem {
            route_id: route,
            leg_role: leg,
            period_hour_unix: ts,
            raw_in_bytes: counters.0,
            raw_out_bytes: counters.1,
            wire_rx_bytes: counters.2,
            wire_tx_bytes: counters.3,
            diag_bytes: counters.4,
        });
    }
    Ok(samples)
}
