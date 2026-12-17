//! Operator-owned inbound sockets; a signed route never chooses a bind address.
use std::collections::HashSet;
use std::net::SocketAddr;

use relvo_core::ListenerConfig;
use serde::Deserialize;

use super::ConfigError;

/// Only transports that authenticate a node certificate may be exposed here.
/// Extension listeners additionally require an authenticated runtime registration.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TunnelListenScheme {
    Tls,
    Wss,
    Quic,
    #[serde(rename = "striped_mux")]
    StripedMux,
}

impl TunnelListenScheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Wss => "wss",
            Self::Quic => "quic",
            Self::StripedMux => "striped_mux",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelListenConfig {
    pub scheme: TunnelListenScheme,
    /// Literal IP and fixed nonzero port (UDP for QUIC, otherwise TCP). Hostnames are not resolved.
    pub listen_addr: SocketAddr,
}

pub(crate) const ASSIGNED_TRANSPORTS: [&str; 2] = ["quic", "striped_mux"];

const MAX_TUNNEL_LISTENS: usize = 16;

pub(super) fn validate(configs: &[TunnelListenConfig]) -> Result<(), ConfigError> {
    if configs.len() > MAX_TUNNEL_LISTENS {
        return Err(ConfigError::InvalidField(
            "tunnel_listens: too many listeners",
        ));
    }
    let mut addresses = HashSet::new();
    for config in configs {
        let udp = config.scheme == TunnelListenScheme::Quic;
        if config.listen_addr.port() == 0 || !addresses.insert((udp, config.listen_addr)) {
            return Err(ConfigError::InvalidField(
                "tunnel_listens: duplicate address or zero port",
            ));
        }
    }
    Ok(())
}

pub(crate) fn listeners(
    configs: &[TunnelListenConfig],
) -> Result<Vec<ListenerConfig>, ConfigError> {
    validate(configs)?;
    Ok(configs
        .iter()
        .map(|c| ListenerConfig {
            scheme: c.scheme.as_str().to_owned(),
            listen_addr: c.listen_addr,
            tls_server_name: None,
            pro_extensions: std::collections::HashMap::new(),
        })
        .collect())
}
