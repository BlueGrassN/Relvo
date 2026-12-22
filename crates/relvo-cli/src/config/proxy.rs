//! Local rules use the same proxy policy as a managed, signed rule.
use super::{RuleConfig, parse_trusted_proxies};
use anyhow::{Result, anyhow, bail};
use ipnet::IpNet;
use relvo_agent::runtime::compile::ProxyModes;
use relvo_core::udp::UdpProxyConfig;
use relvo_proto::v1::{OutboundProxyProto, Protocol, ProxyProtoMode};
use serde::{Deserialize, Deserializer, de};

pub(super) fn inbound<'de, D: Deserializer<'de>>(d: D) -> Result<ProxyProtoMode, D::Error> {
    match String::deserialize(d)?.as_str() {
        "off" => Ok(ProxyProtoMode::Off),
        "v1" => Ok(ProxyProtoMode::V1),
        "v2" => Ok(ProxyProtoMode::V2),
        "auto" => Ok(ProxyProtoMode::Auto),
        _ => Err(de::Error::custom("invalid inbound_proxy_protocol")),
    }
}

pub(super) fn outbound<'de, D: Deserializer<'de>>(d: D) -> Result<OutboundProxyProto, D::Error> {
    match String::deserialize(d)?.as_str() {
        "off" => Ok(OutboundProxyProto::Off),
        "v1" => Ok(OutboundProxyProto::V1),
        "v2" => Ok(OutboundProxyProto::V2),
        _ => Err(de::Error::custom("invalid outbound_proxy_protocol")),
    }
}

pub(crate) struct ProxySettings {
    pub(crate) modes: ProxyModes,
    pub(crate) trusted: Vec<IpNet>,
    pub(crate) udp: UdpProxyConfig,
}

impl RuleConfig {
    pub(crate) fn transport(&self) -> Result<Protocol> {
        match self.protocol.as_str() {
            "tcp" => Ok(Protocol::Tcp),
            "udp" => Ok(Protocol::Udp),
            "tcp_udp" => Ok(Protocol::TcpUdp),
            _ => bail!("unsupported rule protocol"),
        }
    }

    pub(crate) fn proxy_settings(&self, protocol: Protocol) -> Result<ProxySettings> {
        let trusted = parse_trusted_proxies(&self.trusted_proxies)?;
        let modes = ProxyModes::for_protocol(
            protocol,
            self.inbound_proxy_protocol,
            self.outbound_proxy_protocol,
            !trusted.is_empty(),
        )
        .map_err(|err| anyhow!("{err}"))?;
        let udp = UdpProxyConfig {
            trusted_proxies: modes.udp_in.then(|| trusted.clone()),
            send_v2: modes.udp_out,
        };
        Ok(ProxySettings {
            modes,
            trusted,
            udp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_transport::proxy_proto::ProxyProtoMode as Mode;

    fn settings(protocol: &str, extra: &str) -> Result<ProxySettings> {
        let rule: RuleConfig = toml::from_str(&format!(
            "id = '11111111-1111-1111-1111-111111111111'\nlisten = '127.0.0.1:3210'\ntarget_host = 'example.org'\ntarget_port = 443\nprotocol = '{protocol}'\n{extra}"
        ))?;
        rule.proxy_settings(rule.transport()?)
    }

    #[test]
    fn explicit_operator_modes_match_signed_policy() {
        let trusted = "trusted_proxies = ['127.0.0.1/32']\n";
        for protocol in ["udp", "tcp_udp"] {
            let disabled = settings(protocol, trusted).unwrap();
            assert!(disabled.udp.trusted_proxies.is_none());
            assert!(!disabled.udp.send_v2);
            for inbound in ["auto", "v2"] {
                let value =
                    format!("inbound_proxy_protocol = '{inbound}'\noutbound_proxy_protocol = 'v2'");
                assert!(settings(protocol, &value).is_err());
                let configured = settings(protocol, &format!("{trusted}{value}")).unwrap();
                assert_eq!(configured.udp.trusted_proxies, Some(configured.trusted));
                assert!(configured.udp.send_v2);
                assert_eq!(
                    configured.modes.tcp_out == Mode::V2Only,
                    protocol == "tcp_udp"
                );
            }
            for direction in ["inbound", "outbound"] {
                assert!(
                    settings(
                        protocol,
                        &format!("{trusted}{direction}_proxy_protocol = 'v1'")
                    )
                    .is_err()
                );
            }
        }
        let text = settings("tcp", "outbound_proxy_protocol = 'v1'").unwrap();
        assert_eq!(text.modes.tcp_out, Mode::V1Only);
        assert!(!text.udp.send_v2);
    }

    #[test]
    fn old_modes_and_ambiguous_outbound_values_are_rejected() {
        for setting in [
            "proxy_mode = 'v2'",
            "udp_proxy = true",
            "inbound_proxy_protocol = 'v2_only'",
            "outbound_proxy_protocol = 'auto'",
            "outbound_proxy_protocol = 'tcp_stream'",
            "outbound_proxy_protocol = 'udp_dgram'",
        ] {
            assert!(settings("tcp", setting).is_err(), "{setting}");
        }
    }
}
