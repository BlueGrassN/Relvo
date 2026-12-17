//! Hub limits, including global and per-node registry bounds.
//! Callers can override the defaults at construction. The default
//! WebSocket frame cap matches the agent's `DEFAULT_MAX_FRAME_BYTES`
//! (8 MiB).

use std::time::Duration;

/// Default max WS message/frame size (agent `DEFAULT_MAX_FRAME_BYTES`).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = relvo_proto::MAX_CONTROL_FRAME_BYTES;

#[derive(Debug, Clone, Copy)]
pub struct HubLimits {
    /// Per-node outbound `mpsc` depth (bounded; full => disconnect).
    pub outbound_per_node: usize,
    /// Inbound channel depth between WS reader and session core.
    pub inbound_per_node: usize,
    /// Fixed window from the first change. The 5 ms default leaves
    /// most of the 50 ms loopback ACK budget for delivery and apply.
    pub debounce: Duration,
    /// Agent heartbeat interval expectation.
    pub heartbeat_interval: Duration,
    /// Missed heartbeats before eviction (last-seen > 3x interval).
    pub heartbeat_misses: u32,
    /// Pre-auth deadline (challenge -> `AuthResponse`).
    pub auth_timeout: Duration,
    /// Max `TrafficBatchReport.items` accepted per report.
    pub max_traffic_items: usize,
    /// Latest-metrics cache bound (nodes).
    pub metrics_cache_nodes: usize,
    /// Pending-reply registry global cap.
    pub pending_global: usize,
    /// Pending-reply registry per-node cap.
    pub pending_per_node: usize,
    /// Pending-reply TTL (default 15 seconds).
    pub pending_ttl: Duration,
    /// Max WS message size and frame size in bytes (both applied).
    pub max_message_size: usize,
    /// Global live WS connection cap (checked before upgrade).
    pub max_connections_global: usize,
    /// Pre-auth connection cap (checked before upgrade/spawn).
    pub max_connections_pre_auth: usize,
}

impl Default for HubLimits {
    fn default() -> Self {
        Self {
            outbound_per_node: 64,
            inbound_per_node: 32,
            debounce: Duration::from_millis(5),
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_misses: 3,
            auth_timeout: Duration::from_secs(10),
            max_traffic_items: relvo_proto::MAX_TRAFFIC_ITEMS,
            metrics_cache_nodes: 4096,
            pending_global: 256,
            pending_per_node: 8,
            pending_ttl: Duration::from_secs(15),
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_connections_global: 1024,
            max_connections_pre_auth: 256,
        }
    }
}
