//! Operator-owned inbound sockets; a signed route never chooses a bind address.
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::OnceLock;

use relvo_core::ListenerConfig;
use serde::Deserialize;

use super::ConfigError;

/// Only transports that authenticate a node certificate may be exposed here.
/// Extension listeners additionally require an authenticated runtime registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelListenScheme {
    Tls,
    Wss,
    CdnWss,
    Extension(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerCarrier {
    Tcp,
    Udp,
}

type Listeners = &'static [(&'static str, ListenerCarrier)];
static EXTENSIONS: OnceLock<Listeners> = OnceLock::new();

/// Supply the executable's fixed listener vocabulary before reading any
/// configs (including self-test and service commands). This does not install
/// or authorize any transport. Socket ownership is checked by carrier.
pub fn register_listener_schemes(schemes: Listeners) -> Result<(), ConfigError> {
    let mut names = HashSet::new();
    if schemes
        .iter()
        .any(|(name, _)| !relvo_proto::is_extension_scheme(name) || !names.insert(name))
    {
        return Err(ConfigError::InvalidField(
            "invalid listener scheme registration",
        ));
    }
    EXTENSIONS
        .set(schemes)
        .map_err(|_| ConfigError::InvalidField("listener schemes already registered"))
}

pub(crate) fn extension(name: &str) -> Option<(&'static str, ListenerCarrier)> {
    EXTENSIONS
        .get()?
        .iter()
        .find(|(key, _)| *key == name)
        .copied()
}

impl<'de> Deserialize<'de> for TunnelListenScheme {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "tls" => Ok(Self::Tls),
            "wss" => Ok(Self::Wss),
            "cdn_wss" => Ok(Self::CdnWss),
            _ => extension(&name)
                .map(|(key, _)| Self::Extension(key))
                .ok_or_else(|| serde::de::Error::custom("unknown listener scheme")),
        }
    }
}

impl TunnelListenScheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Wss => "wss",
            Self::CdnWss => "cdn_wss",
            Self::Extension(name) => name,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelListenConfig {
    pub scheme: TunnelListenScheme,
    /// Literal IP and fixed nonzero port. Hostnames are not resolved.
    pub listen_addr: SocketAddr,
}

const MAX_TUNNEL_LISTENS: usize = 16;

pub(super) fn validate(configs: &[TunnelListenConfig]) -> Result<(), ConfigError> {
    if configs.len() > MAX_TUNNEL_LISTENS {
        return Err(ConfigError::InvalidField(
            "tunnel_listens: too many listeners",
        ));
    }
    let mut addresses = HashSet::new();
    for config in configs {
        let udp = match config.scheme {
            TunnelListenScheme::Tls | TunnelListenScheme::Wss | TunnelListenScheme::CdnWss => false,
            TunnelListenScheme::Extension(name) => {
                let (_, carrier) =
                    extension(name).ok_or(ConfigError::InvalidField("unknown listener scheme"))?;
                carrier == ListenerCarrier::Udp
            }
        };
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
