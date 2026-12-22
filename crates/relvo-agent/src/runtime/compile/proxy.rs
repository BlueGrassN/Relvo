//! One policy for signed rules and local operator configurations.
use relvo_proto::v1::{OutboundProxyProto, Protocol, ProxyProtoMode, RuleSpec};
use relvo_transport::proxy_proto::ProxyProtoMode as TransportMode;

/// A rule can carry both transports. Only enable the applicable legs.
#[derive(Debug, Clone, Copy)]
pub struct ProxyModes {
    pub tcp_in: TransportMode,
    pub tcp_out: TransportMode,
    pub udp_in: bool,
    pub udp_out: bool,
}

impl ProxyModes {
    pub(crate) fn from_spec(spec: &RuleSpec) -> Result<Self, &'static str> {
        Self::for_protocol(
            Protocol::try_from(spec.protocol).map_err(|_| "unknown proxy protocol transport")?,
            ProxyProtoMode::try_from(spec.inbound_proxy_proto)
                .map_err(|_| "unknown inbound_proxy_proto value")?,
            OutboundProxyProto::try_from(spec.outbound_proxy_proto)
                .map_err(|_| "unknown outbound_proxy_proto value")?,
            !spec.trusted_proxies.is_empty(),
        )
    }

    pub fn for_protocol(
        protocol: Protocol,
        inbound: ProxyProtoMode,
        outbound: OutboundProxyProto,
        trusted: bool,
    ) -> Result<Self, &'static str> {
        let tcp = matches!(protocol, Protocol::Tcp | Protocol::TcpUdp);
        let udp = matches!(protocol, Protocol::Udp | Protocol::TcpUdp);
        if !tcp && !udp {
            return Err("unknown proxy protocol transport");
        }
        let incoming = match inbound {
            ProxyProtoMode::Unspecified | ProxyProtoMode::Off => TransportMode::Off,
            ProxyProtoMode::V1 => TransportMode::V1Only,
            ProxyProtoMode::V2 => TransportMode::V2Only,
            ProxyProtoMode::Auto => TransportMode::AutoAccept,
        };
        let outgoing = match outbound {
            OutboundProxyProto::Unspecified | OutboundProxyProto::Off => TransportMode::Off,
            OutboundProxyProto::V1 => TransportMode::V1Only,
            OutboundProxyProto::V2 => TransportMode::V2Only,
        };
        if incoming != TransportMode::Off && !trusted {
            return Err("inbound proxy proto requires trusted_proxies");
        }
        if udp && (incoming == TransportMode::V1Only || outgoing == TransportMode::V1Only) {
            return Err("PROXY protocol v1 requires TCP only");
        }
        Ok(Self {
            tcp_in: if tcp { incoming } else { TransportMode::Off },
            tcp_out: if tcp { outgoing } else { TransportMode::Off },
            udp_in: udp && incoming != TransportMode::Off,
            udp_out: udp && outgoing == TransportMode::V2Only,
        })
    }

    #[must_use]
    pub fn sends_header(self) -> bool {
        self.tcp_out != TransportMode::Off || self.udp_out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modes(protocol: Protocol, inbound: i32, outbound: i32) -> Result<ProxyModes, &'static str> {
        ProxyModes::from_spec(&RuleSpec {
            protocol: protocol.into(),
            inbound_proxy_proto: inbound,
            outbound_proxy_proto: outbound,
            trusted_proxies: vec!["127.0.0.1/32".into()],
            ..Default::default()
        })
    }

    #[test]
    fn signed_proxy_networks_are_explicit_and_shared_by_both_transports() {
        use super::super::{
            CompileParams, GuardOccupancy, RuleCache, RuleMetrics, Uuid, build_guard_tcp_udp,
        };
        use std::sync::Arc;

        let params = CompileParams {
            metrics_for: &|_| Arc::new(RuleMetrics::default()),
            direct_options: relvo_core::sockopt::SocketOptions::default(),
        };
        let compile = |entry: &str| {
            build_guard_tcp_udp(
                &RuleSpec {
                    protocol: Protocol::TcpUdp.into(),
                    inbound_proxy_proto: ProxyProtoMode::V2.into(),
                    trusted_proxies: vec![entry.to_owned()],
                    ..Default::default()
                },
                Uuid::new_v4(),
                Protocol::TcpUdp,
                &params,
                Arc::new(GuardOccupancy::default()),
                &mut RuleCache::new(),
            )
        };
        for entry in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "127.0.0.1/33",
            "::1/129",
        ] {
            assert!(compile(entry).is_err(), "{entry}");
        }
        for (entry, canonical) in [
            ("127.0.0.1/32", "127.0.0.1/32"),
            ("::ffff:127.0.0.1/128", "127.0.0.1/32"),
            ("::1/128", "::1/128"),
        ] {
            let (_, tcp, udp) = compile(entry).unwrap();
            assert_eq!(tcp.trusted_proxies[0].to_string(), canonical);
            assert_eq!(udp.trusted_proxies.unwrap(), tcp.trusted_proxies);
        }
    }

    #[test]
    fn only_new_wire_values_can_select_a_proxy_header() {
        assert!(!modes(Protocol::Tcp, 0, 0).unwrap().sends_header());
        let v1 = modes(Protocol::Tcp, 5, 13).unwrap();
        assert_eq!(v1.tcp_in, TransportMode::V1Only);
        assert_eq!(v1.tcp_out, TransportMode::V1Only);
        assert!(!v1.udp_in && !v1.udp_out);
        for old in [2, 3, 4, -1, 99] {
            assert!(modes(Protocol::Tcp, old, 1).is_err());
        }
        for old in [2, 3, 4, 5, 6, 7, 10, 11, 12, -1, 99] {
            assert!(modes(Protocol::Tcp, 1, old).is_err());
        }
    }

    #[test]
    fn datagram_modes_cannot_enable_text_or_untrusted_proxy_headers() {
        for protocol in [Protocol::Udp, Protocol::TcpUdp] {
            assert!(modes(protocol, 5, 1).is_err());
            assert!(modes(protocol, 1, 13).is_err());
            for inbound in [6, 7] {
                let modes = modes(protocol, inbound, 14).unwrap();
                assert!(modes.udp_in && modes.udp_out && modes.sends_header());
                assert_eq!(
                    modes.tcp_in == TransportMode::Off,
                    protocol == Protocol::Udp
                );
                assert_eq!(
                    modes.tcp_out == TransportMode::Off,
                    protocol == Protocol::Udp
                );
            }
            assert!(
                ProxyModes::for_protocol(
                    protocol,
                    ProxyProtoMode::Auto,
                    OutboundProxyProto::Off,
                    false
                )
                .is_err()
            );
            assert!(!modes(protocol, 7, 1).unwrap().sends_header());
        }
    }
}
