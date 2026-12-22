//! Diagnostics DTOs mirroring `proto/relvo/v1/diag.proto`.
//!
//! REST timestamps are RFC3339 `DateTime<Utc>` (proto carries
//! `*_unix: i64`); ids are `Uuid` (proto carries strings).
//!
//! Adjacent measurements derive the hop from the signed snapshot.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::{DiagStage, LogLevel};

/// Diagnostic probe task descriptor, mirror of `DiagTaskRequest`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagTaskRequestDto {
    pub task_id: Uuid,
    pub rule_id: Uuid,
    pub target_host: String,
    pub target_port: u32,
    pub probe_count: u32,
    pub timeout_ms: u32,
    pub include_hops: bool,
}

/// Throughput probe descriptor, mirror of `DiagThroughputRequest`.
/// No client-supplied tunnel credentials are accepted.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagThroughputRequestDto {
    pub task_id: Uuid,
    pub target_node_id: Uuid,
    pub endpoint: String,
    /// Required transport identifier.
    pub scheme: String,
    pub duration_secs: u32,
    pub streams: u32,
    /// tcp for an authenticated upload, udp for authenticated datagrams.
    #[serde(default = "tcp_protocol")]
    pub protocol: String,
    /// Combined payload across all streams. Defaults to 64 MiB, maximum 256 MiB.
    #[serde(default)]
    pub max_bytes: Option<u32>,
    /// Optional aggregate rate, in bits per second.
    #[serde(default)]
    pub bandwidth_bps: Option<u64>,
    #[serde(default)]
    pub via_endpoint: String,
    #[serde(default)]
    pub server_name: String,
    /// Expected SPKI SHA-256 pin, 64 lowercase hex chars; empty = no pin.
    #[serde(default)]
    pub pinned_spki_sha256: String,
}

/// Selects a complete currently installed route, never a destination address.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagPathRequestDto {
    pub task_id: Uuid,
    pub rule_id: Uuid,
    pub duration_secs: u32,
    pub streams: u32,
    #[serde(default = "tcp_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub max_bytes: Option<u32>,
    #[serde(default)]
    pub bandwidth_bps: Option<u64>,
}

fn tcp_protocol() -> String {
    "tcp".into()
}

/// Task trigger acknowledgement. `[INFERENCE]`: handlers return this with
/// HTTP 202; no spec source pins the body.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagTriggerResponse {
    pub task_id: Uuid,
}

/// One segment result, mirror of `DiagSegmentResult`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagSegmentResultDto {
    pub hop_index: u32,
    pub from_node_id: Uuid,
    pub to_label: String,
    pub latency_ms: f64,
    pub packet_loss_pct: f64,
    pub reachable: bool,
    #[serde(default)]
    pub error_message: String,
    /// Transport handshake RTT (whole ms); omitted when the agent
    /// reported none (proto 0 = unavailable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<f64>,
}

/// Error detail carried by progress events, mirror of proto `ErrorDetail`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagErrorDto {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub params: HashMap<String, String>,
}

/// Streaming progress event, mirror of `DiagProgressEvent`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagProgressEventDto {
    pub task_id: Uuid,
    pub seq: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_state: Option<DiagStage>,
    pub completed: bool,
    pub throughput_mbps: f64,
    pub bytes_transferred: u32,
    pub packets_sent: u32,
    pub packets_received: u32,
    pub packet_loss_pct: f64,
    pub jitter_ms: f64,
    #[serde(default)]
    pub segments: Vec<DiagSegmentResultDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<DiagErrorDto>,
}

/// Reachability probe request, mirror of `ReachabilityProbeRequest`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReachabilityProbeRequestDto {
    pub probe_id: Uuid,
    pub host: String,
    pub port: u32,
    pub timeout_ms: u32,
}

/// Reachability probe result, mirror of `ReachabilityProbeResult`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReachabilityProbeResultDto {
    pub probe_id: Uuid,
    pub reachable: bool,
    pub latency_ms: f64,
    #[serde(default)]
    pub resolved_ip: String,
    #[serde(default)]
    pub error_message: String,
    /// DNS resolution elapsed (whole ms); omitted when the agent
    /// reported none (proto 0 = unavailable, e.g. IP literals).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<u32>,
}

/// Ring-log fetch request, mirror of `RingLogRequest`. `since` is the
/// RFC3339 form of proto `since_unix`; absent = no time filter.
/// Entries returned must already be redacted of secrets (protocol.md §4.1.2).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RingLogRequestDto {
    pub node_id: Uuid,
    /// Max entries to return (most recent tail); 0 = panel-side default cap.
    #[serde(default)]
    pub max_entries: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_level: Option<LogLevel>,
}

/// One ring-log entry, mirror of `RingLogEntry` (typed level only).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RingLogEntryDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<Uuid>,
    pub timestamp: DateTime<Utc>,
    pub level: LogLevel,
    pub target: String,
    pub message: String,
}

/// Ring-log snapshot, mirror of `RingLogSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RingLogSnapshotDto {
    pub node_id: Uuid,
    pub entries: Vec<RingLogEntryDto>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diag_task_request_round_trip() {
        let json = format!(
            r#"{{"task_id":"{}","rule_id":"{}","target_host":"example.com",
                "target_port":443,"probe_count":3,"timeout_ms":2000,
                "include_hops":true}}"#,
            Uuid::nil(),
            Uuid::nil()
        );
        let req: DiagTaskRequestDto = serde_json::from_str(&json).expect("de");
        assert_eq!(req.target_port, 443);
        assert!(req.include_hops);
        assert!(serde_json::from_str::<DiagTaskRequestDto>(r#"{"task_id":"x"}"#).is_err());
    }

    #[test]
    fn throughput_rejects_caller_supplied_tunnel_credentials() {
        let json = format!(
            r#"{{"task_id":"{}","target_node_id":"{}","endpoint":"host:9000","scheme":"tls",
                "duration_secs":5,"streams":2,"tunnel_credential":"cafeBABE"}}"#,
            Uuid::nil(),
            Uuid::nil()
        );
        assert!(serde_json::from_str::<DiagThroughputRequestDto>(&json).is_err());
    }

    #[test]
    fn progress_event_round_trip() {
        let event = DiagProgressEventDto {
            task_id: Uuid::nil(),
            seq: 2,
            stage_state: Some(DiagStage::Running),
            completed: false,
            throughput_mbps: 42.5,
            bytes_transferred: 0,
            packets_sent: 0,
            packets_received: 0,
            packet_loss_pct: 0.0,
            jitter_ms: 0.0,
            segments: vec![DiagSegmentResultDto {
                hop_index: 0,
                from_node_id: Uuid::nil(),
                to_label: "node-a".to_string(),
                latency_ms: 1.25,
                packet_loss_pct: 0.0,
                reachable: true,
                error_message: String::new(),
                handshake_rtt_ms: Some(7),
                dns_ms: None,
            }],
            error: None,
        };
        let json = serde_json::to_string(&event).expect("ser");
        assert!(json.contains("\"stage_state\":\"running\""), "{json}");
        let back: DiagProgressEventDto = serde_json::from_str(&json).expect("de");
        assert_eq!(back.seq, 2);
        assert_eq!(back.segments.len(), 1);
        assert_eq!(back.segments[0].handshake_rtt_ms, Some(7));
    }

    #[test]
    fn reachability_round_trip() {
        let result = ReachabilityProbeResultDto {
            probe_id: Uuid::nil(),
            reachable: true,
            latency_ms: 3.5,
            resolved_ip: "192.0.2.1".to_string(),
            error_message: String::new(),
            dns_ms: Some(4),
        };
        let back: ReachabilityProbeResultDto =
            serde_json::from_str(&serde_json::to_string(&result).expect("ser")).expect("de");
        assert!(back.reachable);
        assert_eq!(back.resolved_ip, "192.0.2.1");
    }

    #[test]
    fn ring_log_round_trip() {
        let snapshot = RingLogSnapshotDto {
            node_id: Uuid::nil(),
            entries: vec![RingLogEntryDto {
                route_id: None,
                timestamp: DateTime::from_timestamp(1_700_000_000, 0).expect("ts"),
                level: LogLevel::Warn,
                target: "relvo_agent".to_string(),
                message: "slow dial".to_string(),
            }],
        };
        let json = serde_json::to_string(&snapshot).expect("ser");
        assert!(json.contains("\"level\":\"warn\""), "{json}");
        let back: RingLogSnapshotDto = serde_json::from_str(&json).expect("de");
        assert_eq!(back.entries[0].level, LogLevel::Warn);

        let req: RingLogRequestDto = serde_json::from_str(&format!(
            r#"{{"node_id":"{}","max_entries":50,"min_level":"info"}}"#,
            Uuid::nil()
        ))
        .expect("de");
        assert_eq!(req.min_level, Some(LogLevel::Info));
        assert!(req.since.is_none());
    }

    #[test]
    fn trigger_response_round_trip() {
        let resp = DiagTriggerResponse {
            task_id: Uuid::nil(),
        };
        let back: DiagTriggerResponse =
            serde_json::from_str(&serde_json::to_string(&resp).expect("ser")).expect("de");
        assert_eq!(back.task_id, Uuid::nil());
    }
}
