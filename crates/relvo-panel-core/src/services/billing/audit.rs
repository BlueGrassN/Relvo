//! A batch can contain both sides of a base-rate edit. Keep its original
//! (node, sequence, route, leg) receipt key, without attributing the whole
//! total to either price. Only mixed rows need the extra document.
use crate::error::ApiError;
use sea_orm::Value;
use serde_json::json;

use super::{
    apply::DeltaRow,
    build::{Accepted, CalcDelta},
    retirement::Ledger,
};

pub(super) struct Audit<'a> {
    summary: &'a DeltaRow,
    samples: &'a [CalcDelta],
}

type Audits<'a> = Vec<Audit<'a>>;

pub(super) fn split<'a>(
    batches: &[&'a Accepted],
    routes: &Ledger,
) -> Result<(Audits<'a>, Audits<'a>), ApiError> {
    let mut live = Vec::with_capacity(batches.len());
    let mut retired = Vec::new();
    for batch in batches {
        let mut groups = batch
            .deltas
            .chunk_by(|a, b| a.row.route_id == b.row.route_id && a.row.leg_role == b.row.leg_role);
        for summary in &batch.audit_rows {
            let samples = groups
                .next()
                .filter(|rows| {
                    rows[0].row.route_id == summary.route_id
                        && rows[0].row.leg_role == summary.leg_role
                })
                .ok_or_else(|| ApiError::internal("missing audit samples"))?;
            let target = if routes.live.contains_key(&summary.route_id) {
                &mut live
            } else {
                &mut retired
            };
            target.push(Audit { summary, samples });
        }
        if groups.next().is_some() {
            return Err(ApiError::internal("unassigned audit samples"));
        }
    }
    Ok((live, retired))
}

impl Audit<'_> {
    pub(super) fn mixed(&self) -> bool {
        // The canonical sample order is (route, leg, time). A return to
        // the same multiplier still has a distinct rate start.
        self.samples[0].rate_from != self.samples[self.samples.len() - 1].rate_from
    }

    pub(super) fn values(&self) -> [Value; 12] {
        let r = self.summary;
        let single = !self.mixed();
        [
            r.node_id.into(),
            r.seq_id.into(),
            r.route_id.into(),
            r.leg_role.clone().into(),
            r.raw_in_bytes.into(),
            r.raw_out_bytes.into(),
            r.wire_rx_bytes.into(),
            r.wire_tx_bytes.into(),
            r.diag_bytes.into(),
            single.then_some(r.applied_multiplier_bps).into(),
            single.then_some(r.applied_overhead_bps).into(),
            r.billed_bytes.into(),
        ]
    }

    pub(super) fn segmented(&self) -> [Value; 13] {
        // Assemble this only after settlement. Both charge and NIC usage
        // are the actual increments, including any rounding at the cut.
        let detail = self.mixed().then(|| {
            serde_json::Value::Array(
                self.samples
                    .iter()
                    .map(|d| {
                        let r = &d.row;
                        json!({
                            "at_unix": d.period_hour_unix,
                            "rate_from_unix": d.rate_from,
                            "direction": d.direction.as_stored_str(),
                            "applied_multiplier_bps":r.applied_multiplier_bps,
                            "applied_overhead_bps":r.applied_overhead_bps,
                            "raw_in_bytes":r.raw_in_bytes,
                            "raw_out_bytes":r.raw_out_bytes,
                            "wire_rx_bytes":r.wire_rx_bytes,
                            "wire_tx_bytes":r.wire_tx_bytes,
                            "diag_bytes":r.diag_bytes,
                            "billed_bytes":r.billed_bytes,
                            "node_direction": d.node_direction,
                            "counted_bytes":d.counted,
                        })
                    })
                    .collect(),
            )
        });
        let [
            node,
            sequence,
            route,
            leg,
            inbound,
            outbound,
            received,
            transmitted,
            diagnostics,
            multiplier,
            overhead,
            billed,
        ] = self.values();
        [
            node,
            sequence,
            route,
            leg,
            inbound,
            outbound,
            received,
            transmitted,
            diagnostics,
            multiplier,
            overhead,
            billed,
            Value::from(detail),
        ]
    }
}
