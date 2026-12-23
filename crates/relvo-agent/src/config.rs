//! Agent TOML configuration loader.
//!
//! Operator-owned bootstrap config: panel endpoints, SPKI pins,
//! enroll origin, identity/state paths, and the optional
//! control-plane proxy. Loaded with `deny_unknown_fields`, bounded
//! file reads, and fail-closed validation:
//! - `agent_endpoints` must be `wss://` (enroll origin `https://`);
//! - pins must be exactly 64 lowercase hex chars;
//! - proxy kind/host/port are validated before any dial.
//!
//! Secrets (proxy password) are held in `Zeroizing` and redacted in
//! `Debug`. Relative identity paths resolve against the config
//! file's directory. The loader only *reads* the environment-free
//! file; it never mutates process env.

pub(crate) mod tunnel;
mod websockets;
pub use tunnel::{
    ListenerCarrier, TunnelListenConfig, TunnelListenScheme, register_listener_schemes,
};
pub use websockets::WebSockets;

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use relvo_control_config::{LoadError, PublicControlError};
use relvo_crypto::Zeroizing;
use serde::{Deserialize, Deserializer};

use crate::proxy_dial::{Endpoint, ProxyDialError, parse_spki_pin};

/// Upper bound on the TOML config file (configs are small; anything
/// larger is a misconfiguration, never streamed into memory whole).
pub const MAX_CONFIG_BYTES: u64 = 256 * 1024;
/// Upper bound on endpoints/pins lists (fail closed on absurd input).
pub const MAX_ENDPOINTS: usize = relvo_proto::MAX_CONTROL_ENDPOINTS;
/// Upper bound on the enroll token file read by callers via this crate.
pub const MAX_TOKEN_BYTES: u64 = 8 * 1024;

/// Operator override bounds the shared inbound tunnel semaphore.
pub const MAX_TUNNEL_CONNECTIONS: usize = 16_384;

const fn default_tunnel_max_connections() -> usize {
    relvo_core::tunnel_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS
}

/// Redacted configuration failure: carries a static field name (or a
/// coarse classification) only — never file contents, URLs, or
/// credentials — mirroring `relvo-cli`'s `TrustError` pattern.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Reading `path` failed with this I/O error kind.
    #[error("reading config: {0:?}")]
    Read(io::ErrorKind),
    /// The config file exceeded [`MAX_CONFIG_BYTES`].
    #[error("config file exceeds size limit")]
    TooLarge,
    /// TOML text did not parse into the strict schema.
    #[error("invalid config: {0}")]
    Parse(&'static str),
    /// A field failed validation (named statically).
    #[error("invalid config field: {0}")]
    InvalidField(&'static str),
    /// An explicit request was refused before producing a runtime configuration.
    #[error("{0}")]
    PublicControl(PublicControlError),
}

impl ConfigError {
    /// Keep existing startup/enroll errors redacted; only the fixed public
    /// selection reason may be surfaced separately.
    #[must_use]
    pub const fn startup_message(&self) -> &'static str {
        match self {
            Self::PublicControl(reason) => reason.message(),
            _ => "invalid agent configuration",
        }
    }
}

impl From<io::Error> for ConfigError {
    fn from(error: io::Error) -> Self {
        Self::Read(error.kind())
    }
}

/// Control-plane proxy kind (operator config only, never panel-set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    /// HTTP proxy (`CONNECT` for the raw path, `http` for reqwest).
    #[default]
    Http,
    /// SOCKS5 proxy.
    Socks5,
}

/// Operator-configured control-plane proxy. The password is
/// `Zeroizing` and redacted in `Debug`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlProxyConfig {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, deserialize_with = "de_zeroizing_opt")]
    pub password: Option<Zeroizing<String>>,
}

fn de_zeroizing_opt<'de, D>(deserializer: D) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.map(Zeroizing::new))
}

impl fmt::Debug for ControlProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlProxyConfig")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Bootstrap trust for the enroll POST (before any identity exists).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollConfig {
    /// HTTPS panel origin for `POST /enroll`, e.g. `https://panel:8443`.
    pub base_url: String,
}

/// On-disk identity locations under the agent state directory.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// State directory holding key/cert/CA/node-id/endpoints files.
    pub state_dir: PathBuf,
    /// Private key file name/path (default `node.key.pem` in `state_dir`).
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Node certificate PEM (default `node.cert.pem`).
    #[serde(default)]
    pub cert_file: Option<PathBuf>,
    /// Private CA bundle PEM (default `ca.pem`).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Persisted node id (default `node_id.txt`).
    #[serde(default)]
    pub node_id_file: Option<PathBuf>,
    /// Persisted `agent_endpoints` (default `agent_endpoints.txt`).
    #[serde(default)]
    pub endpoints_file: Option<PathBuf>,
}

impl IdentityConfig {
    fn resolve(&self, base: &Path, file: Option<&PathBuf>, default: &str) -> PathBuf {
        match file {
            Some(p) if p.is_absolute() => p.clone(),
            Some(p) => base.join(&self.state_dir).join(p),
            None => base.join(&self.state_dir).join(default),
        }
    }

    #[must_use]
    pub fn key_path(&self, base: &Path) -> PathBuf {
        self.resolve(base, self.key_file.as_ref(), "node.key.pem")
    }

    #[must_use]
    pub fn cert_path(&self, base: &Path) -> PathBuf {
        self.resolve(base, self.cert_file.as_ref(), "node.cert.pem")
    }

    #[must_use]
    pub fn ca_path(&self, base: &Path) -> PathBuf {
        self.resolve(base, self.ca_file.as_ref(), "ca.pem")
    }

    #[must_use]
    pub fn node_id_path(&self, base: &Path) -> PathBuf {
        self.resolve(base, self.node_id_file.as_ref(), "node_id.txt")
    }

    #[must_use]
    pub fn endpoints_path(&self, base: &Path) -> PathBuf {
        self.resolve(base, self.endpoints_file.as_ref(), "agent_endpoints.txt")
    }

    #[must_use]
    pub fn state_dir_path(&self, base: &Path) -> PathBuf {
        if self.state_dir.is_absolute() {
            self.state_dir.clone()
        } else {
            base.join(&self.state_dir)
        }
    }
}

/// Fully validated agent configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Bootstrap `wss://` control endpoints, in failover order.
    /// May be empty pre-enroll (enroll response supplies them).
    #[serde(default)]
    pub agent_endpoints: Vec<String>,
    /// Bootstrap panel SPKI pins (64 lowercase hex each).
    #[serde(default)]
    pub panel_spki_pins: Vec<String>,
    /// Optional pinned panel Ed25519 public key (64 lowercase hex)
    /// used to verify `EndpointsUpdate` before any `AuthResult`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_public_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll: Option<EnrollConfig>,
    pub identity: IdentityConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_proxy: Option<ControlProxyConfig>,
    /// Offline cap for control-plane loss (canonical semantics,
    /// agent-wide): `None` = forwarding continues indefinitely
    /// from the last verified snapshot AND mTLS offline grace
    /// runs until the local certificate's expiry. The link observer
    /// fixes that deadline when the control connection drops. This
    /// TOML key is the sole source of the cap.
    /// `Some(cap)` = cap both: grace is `cap` seconds verbatim
    /// and the supervisor force-flushes traffic per tick once
    /// exceeded (listeners are not torn down; see supervisor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_offline_secs: Option<u64>,
    /// Reported agent version in `AuthResponse` (default: crate version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    /// Explicit operator-owned mTLS sockets; empty preserves direct-only installations.
    #[serde(default)]
    pub tunnel_listens: Vec<TunnelListenConfig>,
    /// Shared cap on tunnel handshakes and active handlers across all listeners.
    #[serde(default = "default_tunnel_max_connections")]
    pub tunnel_max_connections: usize,
    #[serde(default)]
    pub websockets: WebSockets,
    /// No recording or local reader unless explicitly configured by the operator.
    #[serde(default)]
    pub source_audit: Option<crate::source_audit::Settings>,
}

impl AgentConfig {
    /// Load and validate the TOML config at `path` (bounded read).
    /// Relative identity paths resolve against `path`'s directory.
    pub fn load(path: &Path) -> Result<(Self, PathBuf), ConfigError> {
        let text = read_limited_text(path, MAX_CONFIG_BYTES)?;
        let config = Self::from_toml_str(&text)?;
        let base = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        Ok((config, base))
    }

    /// Parse from TOML text and validate (no filesystem access).
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        if text.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let config: Self =
            relvo_control_config::private_config(text).map_err(|error| match error {
                LoadError::InvalidToml => ConfigError::Parse("toml"),
                LoadError::PublicControl(reason) => ConfigError::PublicControl(reason),
            })?;
        config.validate()?;
        Ok(config)
    }

    /// Fail-closed validation of every field.
    pub fn validate(&self) -> Result<(), ConfigError> {
        tunnel::validate(&self.tunnel_listens)?;
        if !(1..=MAX_TUNNEL_CONNECTIONS).contains(&self.tunnel_max_connections)
            || self.tunnel_max_connections < self.tunnel_listens.len()
        {
            return Err(ConfigError::InvalidField("tunnel_max_connections"));
        }
        self.websockets.validate(&self.tunnel_listens)?;
        if let Some(audit) = &self.source_audit {
            audit.validate()?;
        }
        if self.agent_endpoints.len() > MAX_ENDPOINTS || self.panel_spki_pins.len() > MAX_ENDPOINTS
        {
            return Err(ConfigError::InvalidField("agent_endpoints/panel_spki_pins"));
        }
        for endpoint in &self.agent_endpoints {
            validate_wss_endpoint(endpoint)?;
        }
        for pin in &self.panel_spki_pins {
            parse_spki_pin(pin).map_err(|_| ConfigError::InvalidField("panel_spki_pins"))?;
        }
        if let Some(key_hex) = &self.panel_public_key_hex {
            validate_panel_key_hex(key_hex)?;
        }
        if let Some(enroll) = &self.enroll {
            validate_https_origin(&enroll.base_url)?;
        }
        if let Some(proxy) = &self.control_proxy {
            validate_proxy(proxy)?;
        }
        if self.identity.state_dir.as_os_str().is_empty() {
            return Err(ConfigError::InvalidField("identity.state_dir"));
        }
        Ok(())
    }

    /// Parsed bootstrap endpoints (failover order preserved).
    pub fn endpoints(&self) -> Result<Vec<Endpoint>, ConfigError> {
        self.agent_endpoints
            .iter()
            .map(|raw| {
                Endpoint::parse(raw).map_err(|_| ConfigError::InvalidField("agent_endpoints"))
            })
            .collect()
    }

    /// Parsed bootstrap SPKI pins.
    pub fn spki_pins(&self) -> Result<Vec<[u8; 32]>, ProxyDialError> {
        self.panel_spki_pins
            .iter()
            .map(|p| parse_spki_pin(p))
            .collect()
    }

    #[must_use]
    pub fn version(&self) -> &str {
        self.agent_version
            .as_deref()
            .unwrap_or(env!("CARGO_PKG_VERSION"))
    }

    /// Compute the configured allowance using the same translation
    /// as the live link observer (`relvo_crypto::crl::effective_offline_grace_secs`).
    ///
    /// `Some(cap)` returns `cap` verbatim. `None` returns the
    /// seconds from `disconnected_at_unix` (pass the disconnect
    /// instant — at the transition `now == disconnected_at`; the
    /// observer computes once and caches) until
    /// `cert_expires_at_unix`, clamped ≥ 0: indefinite forwarding
    /// with grace until cert expiry. Result is in grace-seconds
    /// (≥ 0); convert with `u64::try_from(..).unwrap_or(0)`.
    #[must_use]
    pub fn effective_grace_secs(
        &self,
        cert_expires_at_unix: i64,
        disconnected_at_unix: i64,
    ) -> i64 {
        let secs = relvo_crypto::crl::effective_offline_grace_secs(
            self.max_offline_secs,
            cert_expires_at_unix,
            disconnected_at_unix,
        );
        i64::try_from(secs).unwrap_or(i64::MAX)
    }
}

/// `wss://` only, host present, no userinfo (shared by config load,
/// enroll-response handling, and signed endpoint updates).
pub fn validate_wss_endpoint(raw: &str) -> Result<Endpoint, ConfigError> {
    if !raw.starts_with("wss://") {
        return Err(ConfigError::InvalidField("agent_endpoints"));
    }
    Endpoint::parse(raw).map_err(|_| ConfigError::InvalidField("agent_endpoints"))
}

/// HTTPS origin only for the enroll POST (no plaintext panel links
/// in operator config; loopback HTTP is a test-seam concern handled
/// by the enroll client's injected `reqwest::Client`, not config).
pub fn validate_https_origin(raw: &str) -> Result<(), ConfigError> {
    let url = reqwest::Url::parse(raw).map_err(|_| ConfigError::InvalidField("enroll.base_url"))?;
    if url.scheme() != "https"
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConfigError::InvalidField("enroll.base_url"));
    }
    Ok(())
}

fn validate_panel_key_hex(key_hex: &str) -> Result<(), ConfigError> {
    // 64 lowercase hex chars (Ed25519 public key), same rule as pins.
    if key_hex.len() != 64 {
        return Err(ConfigError::InvalidField("panel_public_key_hex"));
    }
    parse_spki_pin(key_hex)
        .map(|_| ())
        .map_err(|_| ConfigError::InvalidField("panel_public_key_hex"))
}

fn validate_proxy(proxy: &ControlProxyConfig) -> Result<(), ConfigError> {
    if proxy.host.trim().is_empty() || proxy.port == 0 {
        return Err(ConfigError::InvalidField("control_proxy"));
    }
    if proxy.password.is_some() && proxy.username.is_none() {
        return Err(ConfigError::InvalidField("control_proxy.username"));
    }
    Ok(())
}

/// Bounded text read: at most `max + 1` bytes are pulled from disk;
/// oversize files fail closed instead of allocating unboundedly.
pub fn read_limited_text(path: &Path, max: u64) -> Result<String, ConfigError> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if bytes.len() as u64 + read as u64 > max {
            return Err(ConfigError::TooLarge);
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    String::from_utf8(bytes).map_err(|_| ConfigError::Parse("utf8"))
}
