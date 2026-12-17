//! Shared REST DTO enums.
//!
//! REST DTO enums serialize as `snake_case`, matching the values
//! services store in the database (e.g. `tcp_udp`, `nic_tx_only`).
//! The `ErrorCode` in `crate::error` keeps its `SCREAMING_SNAKE_CASE` form and
//! is not part of this convention.
//!
//! For node status, lifecycle, cutoff, DNS, port mapping and sync state,
//! REST uses the database vocabulary. The service layer translates
//! between REST and protobuf. Two exceptions, `ProxyProtoMode` and
//! `OutboundProxyProto`, follow transport semantics
//! (`auto_accept|v1_only|v2_only`, `tcp_stream|udp_dgram|auto`).
//! The database strings are ambiguous because inbound and outbound
//! wire values are deliberately disjoint (protocol.md).
//! `#[derive(Default)]` variants mark the REST-side default only;
//! they do not correspond to the proto `*_UNSPECIFIED` zero values.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Wire protocol of a route (`tcp | udp | tcp_udp`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
    TcpUdp,
}

/// Node availability, blueprint §5 `NODE.status` vocabulary.
/// Proto `NodeStatus` additionally has pending/fused/revoked; mapping is a
/// service-layer concern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Online,
    Offline,
    Drain,
    PausedQuota,
}

/// Node provenance, blueprint §5 `NODE.origin`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeOrigin {
    #[default]
    Local,
    Peer,
}

/// Per-node NIC billing direction, blueprint §5 `NODE.node_billing_direction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeBillingDirection {
    NicTxOnly,
    NicMaxRxTx,
    NicBidirRxPlusTx,
}

/// Action when a node passes its monthly traffic limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OverLimitAction {
    Alert,
    NoNew,
    Drain,
    Pause,
}

/// Role of a node group, blueprint §5 `NODE_GROUP.role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeGroupRole {
    Ingress,
    Egress,
    Relay,
    Hybrid,
}

/// Group-level billing direction; distinct from the per-node NIC direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeGroupBillingDirection {
    BothSum,
    MaxInout,
    EgressOnly,
}

/// How leg usage combines into a group multiplier. Distinct from proto
/// `MultiplierMode` (rate-curve selection), which is not surfaced in REST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeGroupMultiplierMode {
    IngressOnly,
    Sum,
    Product,
}

/// Route lifecycle, blueprint §5 `ROUTE.lifecycle_state` vocabulary.
/// Proto `RouteLifecycleState` has eight states; mapping is service-owned.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    ToSchema,
    sea_orm::EnumIter,
    sea_orm::DeriveActiveEnum,
)]
#[sea_orm(rs_type = "String", db_type = "Text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum RouteLifecycleState {
    Active,
    Suspended,
    ExpiredSuspended,
    QuotaExceeded,
    SuspendedPro,
}

/// Route listener matcher kind, blueprint §5 `ROUTE.matcher_type`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatcherType {
    #[default]
    Port,
    TlsSni,
}

/// Port mapping mode, blueprint §5 `ROUTE.port_map_mode`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PortMapMode {
    #[default]
    OneToOne,
    ManyToOne,
}

/// Tunnel establishment direction, blueprint §5 `ROUTE.direction`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TunnelDirection {
    #[default]
    Forward,
    Reverse,
}

/// DNS resolution preference, blueprint §5 `ROUTE.dns_policy` vocabulary.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsPolicy {
    #[default]
    PreferV4,
    PreferV6,
    V4Only,
    V6Only,
}

/// Behaviour when a quota is exhausted. Shared by REST and database rows.
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    ToSchema,
    sea_orm::EnumIter,
    sea_orm::DeriveActiveEnum,
)]
#[sea_orm(rs_type = "String", db_type = "Text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum CutoffMode {
    #[default]
    HardCut,
    GracefulDrain,
}

/// Traffic reset cadence, blueprint §5 `reset_cycle` values.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResetCycle {
    #[default]
    None,
    Monthly,
    #[serde(rename = "rolling_30d")]
    Rolling30d,
}

/// Inbound PROXY protocol acceptance (`off | auto_accept | v1_only | v2_only`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtoMode {
    #[default]
    Off,
    AutoAccept,
    V1Only,
    V2Only,
}

/// Outbound (egress) PROXY protocol emission. Wire values are deliberately
/// disjoint from `ProxyProtoMode` 2..=4; see `docs/protocol.md`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutboundProxyProto {
    #[default]
    Off,
    TcpStream,
    UdpDgram,
    Auto,
}

/// Per-node sync state of a route, blueprint §5 `ROUTE_NODE_STATUS.state`
/// vocabulary (`synced` here vs `applied` in proto `SyncState`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    Synced,
    #[default]
    Pending,
    Failed,
}

/// Traffic rollup bucket granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BucketType {
    Minute,
    Hour,
    Day,
}

/// Batch route creation atomicity mode (blueprint §12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BatchMode {
    Atomic,
    BestEffort,
}

/// Workspace kind, blueprint §5 `WORKSPACE.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKind {
    Personal,
    Team,
}

/// User role, blueprint §5 `USER.role` (`super_admin | user`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    SuperAdmin,
    User,
}

/// Diagnostic task stage (proto `DiagStage`, minus the unspecified zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagStage {
    Started,
    Running,
    Completed,
    Failed,
}

/// Log severity (proto `LogLevel`, minus the unspecified zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_serialize_snake_case() {
        let cases: Vec<(String, &str)> = vec![
            (
                serde_json::to_string(&Protocol::TcpUdp).expect("ser"),
                "tcp_udp",
            ),
            (
                serde_json::to_string(&NodeStatus::PausedQuota).expect("ser"),
                "paused_quota",
            ),
            (
                serde_json::to_string(&NodeBillingDirection::NicTxOnly).expect("ser"),
                "nic_tx_only",
            ),
            (
                serde_json::to_string(&NodeBillingDirection::NicBidirRxPlusTx).expect("ser"),
                "nic_bidir_rx_plus_tx",
            ),
            (
                serde_json::to_string(&RouteLifecycleState::QuotaExceeded).expect("ser"),
                "quota_exceeded",
            ),
            (
                serde_json::to_string(&RouteLifecycleState::SuspendedPro).expect("ser"),
                "suspended_pro",
            ),
            (
                serde_json::to_string(&MatcherType::TlsSni).expect("ser"),
                "tls_sni",
            ),
            (
                serde_json::to_string(&PortMapMode::ManyToOne).expect("ser"),
                "many_to_one",
            ),
            (
                serde_json::to_string(&DnsPolicy::PreferV4).expect("ser"),
                "prefer_v4",
            ),
            (
                serde_json::to_string(&CutoffMode::GracefulDrain).expect("ser"),
                "graceful_drain",
            ),
            (
                serde_json::to_string(&ResetCycle::Rolling30d).expect("ser"),
                "rolling_30d",
            ),
            (
                serde_json::to_string(&ProxyProtoMode::V1Only).expect("ser"),
                "v1_only",
            ),
            (
                serde_json::to_string(&OutboundProxyProto::UdpDgram).expect("ser"),
                "udp_dgram",
            ),
            (
                serde_json::to_string(&SyncState::Synced).expect("ser"),
                "synced",
            ),
            (
                serde_json::to_string(&BatchMode::BestEffort).expect("ser"),
                "best_effort",
            ),
            (
                serde_json::to_string(&UserRole::SuperAdmin).expect("ser"),
                "super_admin",
            ),
            (
                serde_json::to_string(&NodeGroupBillingDirection::BothSum).expect("ser"),
                "both_sum",
            ),
            (
                serde_json::to_string(&NodeGroupMultiplierMode::IngressOnly).expect("ser"),
                "ingress_only",
            ),
        ];
        for (actual, expected) in cases {
            assert_eq!(actual, format!("\"{expected}\""));
        }
    }

    #[test]
    fn enums_round_trip() {
        assert_eq!(
            serde_json::from_str::<ResetCycle>("\"rolling_30d\"").expect("de"),
            ResetCycle::Rolling30d
        );
        assert_eq!(
            serde_json::from_str::<Protocol>("\"tcp_udp\"").expect("de"),
            Protocol::TcpUdp
        );
    }
}
