//! Traffic rollup DTOs (consumer: `routes/traffic.rs`).
//!
//! Ingest types (`TrafficBatchReport`, `TrafficDeltaItem`) are proto/hub
//! types and deliberately not duplicated here; the hub converts them into
//! rollups. Query shape is `[INFERENCE]` (no spec source pins parameter
//! names): `bucket_type` doubles as the granularity selector, and `from` /
//! `to` bound `bucket_start` inclusively at the service layer.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::BucketType;

/// Rollup list query parameters shared by route and node endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficRollupQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_type: Option<BucketType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<DateTime<Utc>>,
}

/// Per-route traffic rollup row, blueprint §5 `TRAFFIC_ROLLUP`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficRollupResponse {
    pub route_id: Uuid,
    pub bucket_type: BucketType,
    pub bucket_start: DateTime<Utc>,
    pub raw_in_bytes: i64,
    pub raw_out_bytes: i64,
    pub wire_bytes: i64,
    pub billed_bytes: i64,
}

/// Per-node NIC rollup row, blueprint §5 `NODE_TRAFFIC_ROLLUP`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeTrafficRollupResponse {
    pub node_id: Uuid,
    pub bucket_type: BucketType,
    pub bucket_start: DateTime<Utc>,
    pub nic_rx_bytes: i64,
    pub nic_tx_bytes: i64,
    pub counted_quota_bytes: i64,
}

/// Host interface counter deltas in a UTC bucket. These measurements
/// include other applications in the agent's network namespace. They
/// are independent of application traffic and never affect quotas.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InterfaceTrafficResponse {
    pub node_id: Uuid,
    pub bucket_type: BucketType,
    pub bucket_start: DateTime<Utc>,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub observed_seconds: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_rollup_round_trip() {
        let row = TrafficRollupResponse {
            route_id: Uuid::nil(),
            bucket_type: BucketType::Hour,
            bucket_start: DateTime::from_timestamp(1_700_000_000, 0).expect("ts"),
            raw_in_bytes: 10,
            raw_out_bytes: 20,
            wire_bytes: 30,
            billed_bytes: 33,
        };
        let json = serde_json::to_string(&row).expect("ser");
        assert!(json.contains("\"bucket_type\":\"hour\""), "{json}");
        let back: TrafficRollupResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.billed_bytes, 33);
    }

    #[test]
    fn node_rollup_round_trip() {
        let row = NodeTrafficRollupResponse {
            node_id: Uuid::nil(),
            bucket_type: BucketType::Day,
            bucket_start: DateTime::from_timestamp(1_700_000_000, 0).expect("ts"),
            nic_rx_bytes: 100,
            nic_tx_bytes: 200,
            counted_quota_bytes: 200,
        };
        let back: NodeTrafficRollupResponse =
            serde_json::from_str(&serde_json::to_string(&row).expect("ser")).expect("de");
        assert_eq!(back.counted_quota_bytes, 200);
    }

    #[test]
    fn rollup_query_strict_and_optional() {
        let q: TrafficRollupQuery = serde_json::from_str(r#"{"bucket_type":"day"}"#).expect("de");
        assert_eq!(q.bucket_type, Some(BucketType::Day));
        assert!(q.from.is_none() && q.to.is_none());
        assert!(serde_json::from_str::<TrafficRollupQuery>(r#"{"granularity":"day"}"#).is_err());
    }
}
