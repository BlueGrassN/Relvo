//! Fail-closed conversion of wire PROXY protocol settings for each transport.
use relvo_proto::v1::{Protocol, ProxyProtoMode, RuleSpec};
use relvo_transport::proxy_proto::ProxyProtoMode as TransportProxyMode;

pub(super) fn inbound_proxy_mode(spec: &RuleSpec) -> Result<TransportProxyMode, String> {
    match spec.inbound_proxy_proto {
        x if x == i32::from(ProxyProtoMode::Unspecified) || x == i32::from(ProxyProtoMode::Off) => {
            Ok(TransportProxyMode::Off)
        }
        x if x == i32::from(ProxyProtoMode::AutoAccept) => Ok(TransportProxyMode::AutoAccept),
        x if x == i32::from(ProxyProtoMode::V1Only) => Ok(TransportProxyMode::V1Only),
        x if x == i32::from(ProxyProtoMode::V2Only) => Ok(TransportProxyMode::V2Only),
        _ => Err("unknown inbound_proxy_proto value".to_owned()),
    }
}

pub(super) fn outbound_proxy_mode_for(
    outbound: i32,
    protocol: Protocol,
) -> Result<TransportProxyMode, String> {
    let carries_tcp = matches!(protocol, Protocol::Tcp | Protocol::TcpUdp);
    // Direct outbound PP mode for the TCP leg (`dial_direct` writes the
    // header before payload). UDP-only selections stay `Off` here: the
    // UDP leg's header is `UdpProxyConfig::send_v2` at the call site.
    // Tunnel rules compile the same selection; the egress node
    // applies it (ingress never writes a PP header on the tunnel leg).
    Ok(match outbound {
        x if x == i32::from(relvo_proto::v1::OutboundProxyProto::Unspecified)
            || x == i32::from(relvo_proto::v1::OutboundProxyProto::Off) =>
        {
            TransportProxyMode::Off
        }
        x if x == i32::from(relvo_proto::v1::OutboundProxyProto::TcpStream) => {
            if !carries_tcp {
                return Err("outbound proxy proto TCP_STREAM requires a TCP protocol".to_owned());
            }
            TransportProxyMode::V2Only
        }
        x if x == i32::from(relvo_proto::v1::OutboundProxyProto::UdpDgram) => {
            if carries_tcp {
                return Err(
                    "outbound proxy proto UDP_DGRAM requires a UDP-only protocol".to_owned(),
                );
            }
            TransportProxyMode::Off
        }
        x if x == i32::from(relvo_proto::v1::OutboundProxyProto::Auto) => {
            TransportProxyMode::V2Only
        }
        _ => return Err("unsupported outbound_proxy_proto value".to_owned()),
    })
}
