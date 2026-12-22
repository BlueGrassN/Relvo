//! Ingest wire shapes for the billing engine.
//!
//! The frozen proto (`TrafficBatchReport`/`TrafficDeltaItem`,
//! `u64` counters) is converted at the boundary into signed `i64`
//! ER-shaped values. Signed counters make the server-side
//! `>= 0` enforcement explicit and testable (a proto `u64` can only
//! signal negativity as `i64` overflow, which is likewise rejected).
//! `leg_role` travels as the ER string (`ingress|relay|egress|diag`);
//! unknown strings/numerics are rejected fail-closed.

use relvo_proto::v1::{LegRole, TrafficBatchReport};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct IngestItem {
    pub route_id: Uuid,
    /// ER leg string: `ingress`, `relay`, `egress`, or `diag`.
    pub leg_role: String,
    pub raw_in_bytes: i64,
    pub raw_out_bytes: i64,
    pub wire_rx_bytes: i64,
    pub wire_tx_bytes: i64,
    pub diag_bytes: i64,
    /// Required agent-side sample time in Unix seconds.
    pub period_hour_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestBatch {
    pub node_id: Uuid,
    pub seq_id: i64,
    pub reported_at_unix: i64,
    pub items: Vec<IngestItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficBatchAck {
    pub seq_id: i64,
    pub accepted_items: u32,
    /// A transient hint for the reporter. Never part of the durable receipt.
    pub accelerated_rule_ids: Vec<Uuid>,
    pub quota_near_limit: bool,
    pub remaining_bytes: Option<u64>,
}

pub fn validation(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::ValidationFailed, message)
}

pub fn conflict(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Conflict, message)
}

/// Map a proto numeric leg role to `(ER string, proto enum)`.
/// Unknown numerics and `UNSPECIFIED` are rejected (fail-closed).
pub fn leg_from_proto_num(value: i32) -> Result<(String, LegRole), ApiError> {
    match value {
        1 => Ok(("ingress".to_owned(), LegRole::Ingress)),
        2 => Ok(("relay".to_owned(), LegRole::Relay)),
        3 => Ok(("egress".to_owned(), LegRole::Egress)),
        4 => Ok(("diag".to_owned(), LegRole::Diag)),
        _ => Err(validation(format!("unknown leg_role value {value}"))),
    }
}

/// Map an ER leg string to the calculator's proto enum.
pub fn leg_to_proto(leg_role: &str) -> Result<LegRole, ApiError> {
    match leg_role {
        "ingress" => Ok(LegRole::Ingress),
        "relay" => Ok(LegRole::Relay),
        "egress" => Ok(LegRole::Egress),
        "diag" => Ok(LegRole::Diag),
        other => Err(validation(format!("unknown leg_role {other:?}"))),
    }
}

/// A replay page is one bounded request. Keep each original receipt:
/// gaps are allowed but a report must not shadow a previous sequence.
pub(crate) fn validate_page(
    node: Uuid,
    page: &relvo_proto::v1::TrafficBatchPage,
    limit: usize,
) -> Result<(), ApiError> {
    let mut remaining = limit.min(relvo_proto::MAX_TRAFFIC_ITEMS);
    let mut previous = 0;
    if page.reports.is_empty() || page.reports.len() > remaining {
        return Err(validation("invalid traffic replay length"));
    }
    for report in &page.reports {
        if Uuid::try_parse(&report.node_id).ok() != Some(node) {
            return Err(ApiError::forbidden("traffic replay node mismatch"));
        }
        if report.seq_id <= previous || report.items.is_empty() {
            return Err(validation("invalid traffic replay sequence"));
        }
        previous = report.seq_id;
        remaining = remaining
            .checked_sub(report.items.len())
            .ok_or_else(|| validation("traffic replay item limit exceeded"))?;
    }
    Ok(())
}

fn checked_i64(value: u64, field: &str) -> Result<i64, ApiError> {
    i64::try_from(value).map_err(|_| validation(format!("{field} exceeds i64 range")))
}

impl IngestBatch {
    /// Convert a frozen proto report, checking every counter fits the
    /// signed ER columns. `user_id` on items has no ER column (route
    /// attribution is via the route row); a non-empty wire value must
    /// still parse as a UUID, mirroring the hub's identity checks.
    pub fn from_proto(report: &TrafficBatchReport) -> Result<Self, ApiError> {
        let node_id = Uuid::parse_str(&report.node_id)
            .map_err(|_| validation("node_id is not a valid UUID"))?;
        let seq_id = checked_i64(report.seq_id, "seq_id")?;
        let mut items = Vec::with_capacity(report.items.len());
        for item in &report.items {
            let route_id = Uuid::parse_str(&item.rule_id)
                .map_err(|_| validation("rule_id is not a valid UUID"))?;
            if !item.user_id.is_empty() && Uuid::parse_str(&item.user_id).is_err() {
                return Err(validation("user_id is not a valid UUID"));
            }
            let (leg_role, _) = leg_from_proto_num(item.leg_role)?;
            items.push(IngestItem {
                route_id,
                leg_role,
                raw_in_bytes: checked_i64(item.raw_in, "raw_in")?,
                raw_out_bytes: checked_i64(item.raw_out, "raw_out")?,
                wire_rx_bytes: checked_i64(item.wire_rx, "wire_rx")?,
                wire_tx_bytes: checked_i64(item.wire_tx, "wire_tx")?,
                diag_bytes: checked_i64(item.diag_bytes, "diag_bytes")?,
                period_hour_unix: item.period_hour_unix,
            });
        }
        Ok(Self {
            node_id,
            seq_id,
            reported_at_unix: report.reported_at_unix,
            items,
        })
    }
}

/// Cheap whole-batch validation run at enqueue (and re-checked at
/// flush): identity, sequence sanity, non-negative counters, known
/// legs, sane timestamps, item-count bound. Any failure rejects the
/// entire batch — there is no per-item partial accept.
pub fn validate_batch(authed_node: Uuid, batch: &IngestBatch) -> Result<(), ApiError> {
    if batch.node_id != authed_node {
        return Err(ApiError::forbidden(
            "report node_id does not match authenticated node",
        ));
    }
    if batch.seq_id < 1 {
        return Err(validation("seq_id must be >= 1"));
    }
    if batch.reported_at_unix < 1 {
        return Err(validation("reported_at_unix must be > 0"));
    }
    if u32::try_from(batch.items.len()).is_err() {
        return Err(validation("too many items in batch"));
    }
    for item in &batch.items {
        leg_to_proto(&item.leg_role)?;
        for (field, value) in [
            ("raw_in_bytes", item.raw_in_bytes),
            ("raw_out_bytes", item.raw_out_bytes),
            ("wire_rx_bytes", item.wire_rx_bytes),
            ("wire_tx_bytes", item.wire_tx_bytes),
            ("diag_bytes", item.diag_bytes),
        ] {
            if value < 0 {
                return Err(validation(format!(
                    "negative {field} for route {} ({value})",
                    item.route_id
                )));
            }
        }
        if !timestamp_in_range(item.period_hour_unix) {
            return Err(validation("period_hour_unix out of range"));
        }
    }
    if !timestamp_in_range(batch.reported_at_unix) {
        return Err(validation("reported_at_unix out of range"));
    }
    Ok(())
}

/// Range guard so bucket math can never receive absurd timestamps
/// (1970-01-01 .. 2100-01-01).
fn timestamp_in_range(secs: i64) -> bool {
    (1..=4_102_444_800).contains(&secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(raw_in: i64) -> IngestItem {
        IngestItem {
            route_id: Uuid::from_u128(1),
            leg_role: "ingress".to_owned(),
            raw_in_bytes: raw_in,
            raw_out_bytes: 0,
            wire_rx_bytes: 0,
            wire_tx_bytes: 0,
            diag_bytes: 0,
            period_hour_unix: 1_700_000_000,
        }
    }

    #[test]
    fn negative_counter_rejected() {
        let batch = IngestBatch {
            node_id: Uuid::from_u128(9),
            seq_id: 1,
            reported_at_unix: 1_700_000_000,
            items: vec![item(-1)],
        };
        assert!(validate_batch(Uuid::from_u128(9), &batch).is_err());
    }

    #[test]
    fn unknown_leg_rejected() {
        let mut bad = item(0);
        bad.leg_role = "sideways".to_owned();
        let batch = IngestBatch {
            node_id: Uuid::from_u128(9),
            seq_id: 1,
            reported_at_unix: 1_700_000_000,
            items: vec![bad],
        };
        assert!(validate_batch(Uuid::from_u128(9), &batch).is_err());
        assert!(leg_from_proto_num(99).is_err());
        assert!(leg_from_proto_num(0).is_err());
    }

    #[test]
    fn merge_sums_same_route_leg() {
        let batch = IngestBatch {
            node_id: Uuid::from_u128(9),
            seq_id: 1,
            reported_at_unix: 1_700_000_000,
            items: vec![item(10), item(5)],
        };
        let merged = super::super::periods::prepare(&batch)
            .expect("merge")
            .samples;
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].raw_in_bytes, 15);
    }
}
