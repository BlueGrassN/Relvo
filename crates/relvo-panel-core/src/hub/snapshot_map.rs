//! Typed route settings -> proto enum integers for the snapshot
//! builder (`snapshot_db.rs`). Extracted to keep files in bounds.

use relvo_proto::v1::{
    MatcherType as ProtoMatcher, OutboundProxyProto as ProtoOutbound, PortMapMode as ProtoPortMap,
    Protocol as ProtoProtocol, ProxyProtoMode as ProtoInbound,
    RouteLifecycleState as ProtoLifecycle, TunnelDirection as ProtoDirection,
};

use crate::dto::enums::{
    CutoffMode, MatcherType, OutboundProxyProto, PortMapMode, Protocol, ProxyProtoMode,
    RouteLifecycleState, TunnelDirection,
};

fn lifecycle(state: RouteLifecycleState) -> i32 {
    let value = match state {
        RouteLifecycleState::Active => ProtoLifecycle::Active,
        RouteLifecycleState::Suspended | RouteLifecycleState::QuotaExceeded => {
            ProtoLifecycle::SuspendedQuota
        }
        RouteLifecycleState::ExpiredSuspended => ProtoLifecycle::SuspendedExpired,
        RouteLifecycleState::SuspendedPro => ProtoLifecycle::SuspendedProFeature,
    };
    i32::from(value)
}

/// Node-status encoding interim (proto `RuleSpec` carries no
/// node-state field): a `drain` or `paused_quota` node forces every
/// rule's lifecycle to `SuspendedQuota`. The agent compile path
/// only builds listeners for `Active` rules, so suspended rules
/// halt forwarding on that node while staying in its snapshot
/// (resume restores `Active` with a content change, which the
/// hub delta/full logic picks up via hash inequality).
#[must_use]
pub(crate) fn node_forces_suspended(node_status: &str) -> bool {
    matches!(node_status, "drain" | "paused_quota")
}

/// Route lifecycle for one target node: forced `SuspendedQuota`
/// for drain/paused nodes, otherwise the route's own lifecycle.
#[must_use]
pub(crate) fn lifecycle_for_node(raw: RouteLifecycleState, node_status: &str) -> i32 {
    if node_forces_suspended(node_status) {
        i32::from(ProtoLifecycle::SuspendedQuota)
    } else {
        lifecycle(raw)
    }
}

pub(crate) fn protocol(raw: Protocol) -> i32 {
    let value = match raw {
        Protocol::Tcp => ProtoProtocol::Tcp,
        Protocol::Udp => ProtoProtocol::Udp,
        Protocol::TcpUdp => ProtoProtocol::TcpUdp,
    };
    i32::from(value)
}

pub(crate) fn matcher(raw: MatcherType) -> i32 {
    let value = match raw {
        MatcherType::Port => ProtoMatcher::Port,
        MatcherType::TlsSni => ProtoMatcher::TlsSni,
    };
    i32::from(value)
}

pub(crate) fn port_map(raw: PortMapMode) -> i32 {
    // The wire names describe the target: a range increments its base port;
    // PortToPort repeats a single target port for all listeners.
    let value = match raw {
        PortMapMode::OneToOne => ProtoPortMap::Range1To1,
        PortMapMode::ManyToOne => ProtoPortMap::PortToPort,
    };
    i32::from(value)
}

pub(crate) fn direction(raw: TunnelDirection) -> i32 {
    let value = match raw {
        TunnelDirection::Forward => ProtoDirection::Forward,
        TunnelDirection::Reverse => ProtoDirection::Reverse,
    };
    i32::from(value)
}

pub(crate) fn inbound_proxy(raw: ProxyProtoMode) -> i32 {
    let value = match raw {
        ProxyProtoMode::Off => ProtoInbound::Off,
        ProxyProtoMode::AutoAccept => ProtoInbound::AutoAccept,
        ProxyProtoMode::V1Only => ProtoInbound::V1Only,
        ProxyProtoMode::V2Only => ProtoInbound::V2Only,
    };
    i32::from(value)
}

pub(crate) fn outbound_proxy(raw: OutboundProxyProto) -> i32 {
    let value = match raw {
        OutboundProxyProto::Off => ProtoOutbound::Off,
        OutboundProxyProto::TcpStream => ProtoOutbound::TcpStream,
        OutboundProxyProto::UdpDgram => ProtoOutbound::UdpDgram,
        OutboundProxyProto::Auto => ProtoOutbound::Auto,
    };
    i32::from(value)
}

pub(crate) fn cutoff(mode: Option<CutoffMode>) -> i32 {
    use relvo_proto::v1::CutoffMode as Wire;
    match mode {
        Some(CutoffMode::HardCut) => i32::from(Wire::ForceTerminate),
        Some(CutoffMode::GracefulDrain) => i32::from(Wire::KeepExisting),
        None => i32::from(Wire::Unspecified),
    }
}

pub(crate) fn origin(raw: crate::dto::enums::NodeOrigin) -> i32 {
    use crate::dto::enums::NodeOrigin;
    let value = match raw {
        NodeOrigin::Local => relvo_proto::v1::NodeOrigin::Local,
        NodeOrigin::Peer => relvo_proto::v1::NodeOrigin::Peer,
    };
    i32::from(value)
}
