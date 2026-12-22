//! Validate panel inputs before signing a diagnostic task.
use super::{MAX_RING_LOG_ENTRIES, MAX_SEGMENT_PROBES, MAX_THROUGHPUT_SECS, RingLogQuery, invalid};
use crate::{
    dto::{DiagTaskRequestDto, DiagThroughputRequestDto},
    error::ApiError,
    routes::diag_reach::MAX_TIMEOUT_MS,
    services::auth::sha256::hex_decode,
};
use relvo_core::dns::valid_target_host;
use relvo_proto::v1::{
    DiagTaskRequest, DiagThroughputRequest, LogLevel as ProtoLogLevel, RingLogRequest,
};
use uuid::Uuid;
pub(super) fn validate_segment(dto: &DiagTaskRequestDto) -> Result<DiagTaskRequest, ApiError> {
    if dto.task_id.is_nil() {
        return Err(invalid("task_id", "task_id is invalid"));
    }
    if dto.rule_id.is_nil() {
        return Err(invalid("rule_id", "rule_id is invalid"));
    }
    let bare = dto
        .target_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&dto.target_host);
    if dto.target_host.is_empty()
        || dto.target_host.len() > 255
        || dto
            .target_host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || bare.is_empty()
        || !valid_target_host(bare)
    {
        return Err(invalid("target_host", "target_host is invalid"));
    }
    if !(1..=65_535).contains(&dto.target_port) {
        return Err(invalid("target_port", "target_port must be in 1..=65535"));
    }
    if !(1..=MAX_SEGMENT_PROBES).contains(&dto.probe_count) {
        return Err(invalid("probe_count", "probe_count must be in 1..=8"));
    }
    if !(1..=MAX_TIMEOUT_MS).contains(&dto.timeout_ms) {
        return Err(invalid("timeout_ms", "timeout_ms must be in 1..=15000"));
    }
    Ok(DiagTaskRequest {
        task_id: dto.task_id.to_string(),
        rule_id: dto.rule_id.to_string(),
        target_host: dto.target_host.clone(),
        target_port: dto.target_port,
        probe_count: dto.probe_count,
        timeout_ms: dto.timeout_ms,
        include_hops: dto.include_hops,
        next_node_id: String::new(),
    })
}

pub(super) fn transfer_limits(
    protocol: &str,
    streams: u32,
    duration: u32,
    bytes: Option<u32>,
    rate: Option<u64>,
) -> Result<(u32, u64), ApiError> {
    if !(1..=MAX_THROUGHPUT_SECS).contains(&duration) {
        return Err(invalid("duration_secs", "duration_secs must be in 1..=15"));
    }
    let max_bytes = bytes.unwrap_or(relvo_proto::diag::DEFAULT_PAYLOAD_BYTES);
    let bandwidth_bps = rate.unwrap_or_default();
    if !(1024..=relvo_proto::diag::MAX_PAYLOAD_BYTES).contains(&max_bytes) {
        return Err(invalid(
            "max_bytes",
            "max_bytes must be between 1 KiB and 256 MiB",
        ));
    }
    if rate.is_some_and(|rate| {
        !(relvo_proto::diag::MIN_BANDWIDTH_BPS..=relvo_proto::diag::MAX_BANDWIDTH_BPS)
            .contains(&rate)
    }) {
        return Err(invalid(
            "bandwidth_bps",
            "bandwidth_bps must be between 8192 and 10000000000",
        ));
    }
    if !matches!(protocol, "tcp" | "udp") {
        return Err(invalid("protocol", "expected tcp or udp"));
    }
    if !relvo_proto::diag::valid_transfer(protocol, streams, duration, max_bytes, bandwidth_bps) {
        return Err(invalid(
            "streams",
            "TCP requires 1 to 8 streams, UDP requires 1",
        ));
    }
    Ok((max_bytes, bandwidth_bps))
}

pub(super) fn validate_throughput(
    dto: &DiagThroughputRequestDto,
) -> Result<DiagThroughputRequest, ApiError> {
    if dto.task_id.is_nil() {
        return Err(invalid("task_id", "task_id is invalid"));
    }
    if dto.target_node_id.is_nil() {
        return Err(invalid("target_node_id", "target_node_id is invalid"));
    }
    if dto.endpoint.is_empty()
        || dto.endpoint.len() > 512
        || dto
            .endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid("endpoint", "endpoint is invalid"));
    }
    let (max_bytes, bandwidth_bps) = transfer_limits(
        &dto.protocol,
        dto.streams,
        dto.duration_secs,
        dto.max_bytes,
        dto.bandwidth_bps,
    )?;
    if dto.protocol == "udp" && !dto.via_endpoint.is_empty() {
        return Err(invalid(
            "via_endpoint",
            "UDP requires direct adjacent transport",
        ));
    }
    if dto.via_endpoint.len() > 512 || dto.via_endpoint.chars().any(char::is_control) {
        return Err(invalid("via_endpoint", "via_endpoint is invalid"));
    }
    if dto.server_name.len() > 512
        || dto
            .server_name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid("server_name", "server_name is invalid"));
    }
    let pinned = dto.pinned_spki_sha256.to_lowercase();
    if !pinned.is_empty() && (pinned.len() != 64 || hex_decode(&pinned).is_none()) {
        return Err(invalid(
            "pinned_spki_sha256",
            "pinned_spki_sha256 must be empty or 64 hex chars",
        ));
    }
    Ok(DiagThroughputRequest {
        task_id: dto.task_id.to_string(),
        target_node_id: dto.target_node_id.to_string(),
        endpoint: dto.endpoint.clone(),
        scheme: dto.scheme.clone(),
        duration_secs: dto.duration_secs,
        streams: dto.streams,
        rule_id: String::new(),
        protocol: dto.protocol.clone(),
        max_bytes,
        bandwidth_bps,
        via_endpoint: dto.via_endpoint.clone(),
        server_name: dto.server_name.clone(),
        pinned_spki_sha256: pinned,
        tunnel_credential: Vec::new(),
    })
}

fn parse_min_level(raw: &str) -> Result<i32, ApiError> {
    let value = match raw.to_lowercase().as_str() {
        "trace" => ProtoLogLevel::Trace,
        "debug" => ProtoLogLevel::Debug,
        "info" => ProtoLogLevel::Info,
        "warn" => ProtoLogLevel::Warn,
        "error" => ProtoLogLevel::Error,
        _ => return Err(invalid("min_level", "min_level is invalid")),
    };
    Ok(i32::from(value))
}

pub(super) fn validate_ring_log(
    node_id: Uuid,
    query: &RingLogQuery,
) -> Result<RingLogRequest, ApiError> {
    let max_entries = query.max_entries.unwrap_or(0);
    if max_entries > MAX_RING_LOG_ENTRIES {
        return Err(invalid("max_entries", "max_entries must be at most 1000"));
    }
    if query.since_unix.is_some_and(|since| since < 0) {
        return Err(invalid("since_unix", "since_unix must be >= 0"));
    }
    let min_level = match &query.min_level {
        None => i32::from(ProtoLogLevel::Unspecified),
        Some(raw) if raw.is_empty() => i32::from(ProtoLogLevel::Unspecified),
        Some(raw) => parse_min_level(raw)?,
    };
    Ok(RingLogRequest {
        route_id: query.route_id.map(|id| id.to_string()),
        node_id: node_id.to_string(),
        max_entries,
        since_unix: query.since_unix,
        min_level,
    })
}
