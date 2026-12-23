//! Panel TOML configuration.
//!
//! Loaded from `--config FILE` (bounded read, `deny_unknown_fields`)
//! or defaults when no file is given. Environment is consulted only
//! for the log filter (`RUST_LOG` overrides `log_filter`); every
//! other value comes from the file. Secrets never live here except
//! by reference: the CA master key is provisioned at
//! `<secret_dir>/ca_master.key` (0600) by panel-core storage.

use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[path = "config/https.rs"]
mod https;
pub use https::TlsTermination;

/// Hard ceiling for a config file read (bounded `.take(MAX+1)`).
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Database path default (relative to the working directory).
const DEFAULT_DATABASE_PATH: &str = "relvo-panel.db";
/// Listen default: loopback only; terminate TLS / expose via a
/// reverse proxy for public deployments.
const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
/// Bootstrap admin email default (valid per the auth service gate).
const DEFAULT_ADMIN_EMAIL: &str = "admin@relvo.local";
/// Default environment variable carrying the Telegram alert bot
/// token (runtime secret; see `alert_tg_bot_token_env`).
pub const DEFAULT_ALERT_TG_BOT_TOKEN_ENV: &str = "RELVO_ALERT_TG_BOT_TOKEN";
/// Default environment variable carrying the alert webhook
/// bearer secret (runtime secret; see `alert_webhook_secret_env`).
pub const DEFAULT_ALERT_WEBHOOK_SECRET_ENV: &str = "RELVO_ALERT_WEBHOOK_SECRET";

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
pub enum AcmeChallenge {
    #[default]
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
}

/// ACME automation settings (optional, default off).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AcmeConfig {
    /// Master switch. When true, configuration is validated at
    /// startup; see `acme.rs` for the (deferred-provisioning)
    /// disposition of the actual order flow.
    pub enabled: bool,
    pub challenge: AcmeChallenge,
    /// HTTP-01 defaults to the bind IP on port 80. TLS-ALPN-01 defaults
    /// to the HTTPS socket, with an optional separate forwarded listener.
    pub challenge_listen: Option<SocketAddr>,
    /// DNS names the certificate must cover.
    pub domains: Vec<String>,
    /// ACME account contact email.
    pub email: Option<String>,
    /// ACME directory URL override (testing / staging).
    pub directory_url: Option<String>,
    /// Optional PEM trust anchor exclusively for an explicitly configured ACME
    /// directory (e.g. a private CA); never disables TLS verification.
    pub directory_ca_cert: Option<PathBuf>,
    /// Directory where issued certificates are persisted (0600).
    pub cert_dir: Option<PathBuf>,
}

/// Whole panel configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// HTTP(S) listen address.
    pub listen: SocketAddr,
    /// Optional, dedicated cluster mTLS listener for the agent WebSocket.
    pub private_control_listen: Option<SocketAddr>,
    /// During a web mount migration, keep already enrolled agents on
    /// their original mTLS URL. Never mounts an additional web panel.
    pub private_control_previous_base_path: Option<String>,
    /// Hidden URL prefix (`""` = site root, else `/seg...` with no
    /// trailing slash). Everything outside it is a disguised 404.
    pub secret_base_path: String,
    /// SQLite database file path (or a `sqlite://` URL verbatim).
    pub database_path: String,
    /// Filesystem directory holding `ca_master.key` (the CA master
    /// key file). Defaults beside the database file.
    pub secret_dir: Option<PathBuf>,
    /// Public web origin for installation and enrollment.
    pub panel_domain: String,
    /// Ordered WSS addresses for an explicit private bind. Each advertised
    /// address must route to the same end-to-end mTLS listener.
    /// The web-configured database setting takes precedence.
    pub agent_endpoints: Vec<String>,
    /// Email created by first-run bootstrap when the user table
    /// is empty.
    pub admin_email: String,
    /// Directory serving the authenticated install-script /
    /// binary cache (`pkg_cache.rs`).
    pub pkg_cache_dir: PathBuf,
    /// Optional upstream mirror base URL for the binary cache.
    /// **https only**; requires `pkg_upstream_sha256` pins.
    pub pkg_upstream_url: Option<String>,
    /// Operator sha256 pins for upstream artifacts, keyed by
    /// artifact name (e.g. `"relvo-agent" = "abc…"`). This is the
    /// trust anchor for upstream fetches: a fetched artifact is
    /// stored only when its sha256 matches BOTH the pin here and
    /// (when present) the upstream `<name>.sha256` sidecar.
    /// Required (non-empty) whenever `pkg_upstream_url` is set.
    pub pkg_upstream_sha256: std::collections::HashMap<String, String>,
    /// Absolute public base URL (`scheme://host[/secret]`) used to
    /// render the generated fallback installer script addressable.
    /// Defaults to `{http|https}://{panel_domain}{secret_base_path}`
    /// (https when TLS is configured) when unset.
    pub public_base_url: Option<String>,
    /// TLS certificate chain PEM (enables in-process TLS when
    /// paired with `tls_key_path`).
    pub tls_cert_path: Option<PathBuf>,
    /// TLS private key PEM (0600 expected on disk).
    pub tls_key_path: Option<PathBuf>,
    /// Where public TLS is terminated. External is an explicit trusted
    /// reverse-proxy mode; it never enables native ACME or a local key.
    pub tls_termination: TlsTermination,
    /// Exact proxy source addresses authorized to supply X-Forwarded-For
    /// in external TLS mode. An empty list trusts no forwarding headers.
    /// Every listed proxy must append its actual client IP or replace the
    /// header with it; no CIDR or wildcard entries are accepted.
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Log filter directive (e.g. `info,relvo_panel=debug`).
    /// `RUST_LOG` in the environment overrides this value.
    pub log_filter: Option<String>,
    /// ACME settings.
    pub acme: AcmeConfig,
    /// NAME of the environment variable holding the Telegram bot
    /// token for operator alerts. Only the name lives in config —
    /// the secret itself is read from the environment at startup
    /// (`RELVO_ALERT_TG_BOT_TOKEN` unless overridden here) and is
    /// never logged or written to the database. `None` ⇒ default
    /// env name.
    pub alert_tg_bot_token_env: Option<String>,
    /// NAME of the environment variable holding the alert webhook
    /// bearer secret, same discipline as
    /// `alert_tg_bot_token_env` (default
    /// `RELVO_ALERT_WEBHOOK_SECRET`).
    pub alert_webhook_secret_env: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8080))),
            private_control_listen: None,
            private_control_previous_base_path: None,
            secret_base_path: String::new(),
            database_path: DEFAULT_DATABASE_PATH.to_owned(),
            secret_dir: None,
            panel_domain: String::new(),
            agent_endpoints: Vec::new(),
            admin_email: DEFAULT_ADMIN_EMAIL.to_owned(),
            pkg_cache_dir: PathBuf::from("pkg-cache"),
            pkg_upstream_url: None,
            pkg_upstream_sha256: std::collections::HashMap::new(),
            public_base_url: None,
            tls_cert_path: None,
            tls_key_path: None,
            tls_termination: TlsTermination::default(),
            trusted_proxy_ips: Vec::new(),
            log_filter: None,
            acme: AcmeConfig::default(),
            alert_tg_bot_token_env: None,
            alert_webhook_secret_env: None,
        }
    }
}

impl Config {
    /// Parse TOML text and validate every field (fail closed).
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let mut config: Self =
            relvo_control_config::private_config(text).map_err(|error| match error {
                relvo_control_config::LoadError::InvalidToml => anyhow::anyhow!(
                    "invalid panel configuration: invalid TOML or configuration fields"
                ),
                relvo_control_config::LoadError::PublicControl(reason) => {
                    anyhow::Error::new(reason)
                }
            })?;
        config.prepare_explicit_https()?;
        config.validate()?;
        Ok(config)
    }

    /// Load from `path` with a bounded read, then validate.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let mut file = std::fs::File::open(path)
            .map_err(|err| anyhow::anyhow!("cannot open config {}: {err}", path.display()))?;
        let mut text = String::new();
        file.by_ref()
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|err| anyhow::anyhow!("cannot read config {}: {err}", path.display()))?;
        if text.len() as u64 > MAX_CONFIG_BYTES {
            anyhow::bail!(
                "config {} exceeds {} bytes",
                path.display(),
                MAX_CONFIG_BYTES
            );
        }
        Self::from_toml(&text)
    }

    /// Validate cross-field invariants. Pure; exercised by tests.
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_secret_base_path(&self.secret_base_path)?;
        if !self.trusted_proxy_ips.is_empty() {
            anyhow::ensure!(
                self.tls_termination == TlsTermination::External,
                "trusted_proxy_ips requires tls_termination = external"
            );
            anyhow::ensure!(
                self.trusted_proxy_ips.len() <= 64
                    && self.trusted_proxy_ips.iter().all(|ip| {
                        let ip = ip.to_canonical();
                        !ip.is_unspecified()
                            && !ip.is_multicast()
                            && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
                    }),
                "trusted_proxy_ips requires at most 64 valid unicast addresses"
            );
        }
        if let Some(previous) = self.private_control_previous_base_path.as_deref() {
            anyhow::ensure!(
                self.private_control_listen.is_some(),
                "private_control_previous_base_path requires private_control_listen"
            );
            validate_secret_base_path(previous)?;
        }
        if let Some(addr) = self.private_control_listen {
            self.private_control_endpoints(addr)?;
        } else if !self.agent_endpoints.is_empty() {
            anyhow::bail!("agent_endpoints requires an explicit private_control_listen");
        }
        if self.database_path.trim().is_empty() {
            anyhow::bail!("database_path must not be empty");
        }
        if self.admin_email.trim().is_empty() || !self.admin_email.contains('@') {
            anyhow::bail!("admin_email must be a valid email address");
        }
        match (&self.tls_cert_path, &self.tls_key_path) {
            (Some(_), None) | (None, Some(_)) => {
                anyhow::bail!("tls_cert_path and tls_key_path must be set together");
            }
            (Some(cert), Some(key)) if cert == key => {
                anyhow::bail!("tls_cert_path and tls_key_path must differ");
            }
            _ => {}
        }
        if let Some(url) = &self.pkg_upstream_url {
            // Upstream trust is anchored in operator pins (below);
            // plain http is refused outright.
            if !url.starts_with("https://") {
                anyhow::bail!("pkg_upstream_url must start with https://");
            }
            if self.pkg_upstream_sha256.is_empty() {
                anyhow::bail!(
                    "pkg_upstream_url requires pkg_upstream_sha256 pins (artifact trust anchor)"
                );
            }
        }
        for (name, pin) in &self.pkg_upstream_sha256 {
            if name.is_empty()
                || name.len() > 128
                || name.starts_with('.')
                || name.contains('/')
                || name.contains('\\')
                || name.contains("..")
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
            {
                anyhow::bail!("invalid pkg_upstream_sha256 artifact name: {name:?}");
            }
            if pin.len() != 64 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
                anyhow::bail!("pkg_upstream_sha256[{name:?}] must be 64 hex chars");
            }
        }
        if let Some(base) = &self.public_base_url
            && !(base.starts_with("https://") || base.starts_with("http://"))
        {
            anyhow::bail!("public_base_url must start with https:// or http://");
        }
        for (field, name) in [
            ("alert_tg_bot_token_env", &self.alert_tg_bot_token_env),
            ("alert_webhook_secret_env", &self.alert_webhook_secret_env),
        ] {
            if let Some(name) = name
                && (name.is_empty()
                    || name.len() > 128
                    || name.chars().any(|c| c.is_whitespace() || c.is_control()))
            {
                anyhow::bail!("{field} must be a valid environment variable name");
            }
        }
        self.acme.validate()
    }

    /// Directory holding `ca_master.key`: explicit `secret_dir`,
    /// else `<database parent>/secrets`, else `./secrets`.
    #[must_use]
    pub fn effective_secret_dir(&self) -> PathBuf {
        if let Some(dir) = &self.secret_dir {
            return dir.clone();
        }
        let db_path = self
            .database_path
            .strip_prefix("sqlite://")
            .unwrap_or(&self.database_path);
        Path::new(db_path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("secrets"), |parent| parent.join("secrets"))
    }

    /// SQLite URL for `sea-orm` connect options. A `sqlite://`
    /// value passes through; a bare path gains `?mode=rwc`.
    #[must_use]
    pub fn database_url(&self) -> String {
        if self.database_path.contains("://") {
            self.database_path.clone()
        } else {
            format!("sqlite://{}?mode=rwc", self.database_path)
        }
    }

    /// Log filter precedence: `RUST_LOG` env, then config, then
    /// `info`. (Environment override is scoped to logging only.)
    #[must_use]
    pub fn effective_log_filter(&self) -> String {
        if let Ok(filter) = std::env::var("RUST_LOG")
            && !filter.trim().is_empty()
        {
            return filter;
        }
        self.log_filter
            .clone()
            .filter(|filter| !filter.trim().is_empty())
            .unwrap_or_else(|| "info".to_owned())
    }

    /// Resolve the Telegram bot token from the environment
    /// (variable named by `alert_tg_bot_token_env`, default
    /// `RELVO_ALERT_TG_BOT_TOKEN`). The value is a runtime secret:
    /// returned zeroizing, never logged, never persisted.
    /// Blank/unset ⇒ `None` (Telegram alerting then fails
    /// validation loudly in the dispatcher, by design).
    #[must_use]
    pub fn alert_tg_bot_token(&self) -> Option<relvo_crypto::Zeroizing<String>> {
        Self::alert_secret_from_env(
            self.alert_tg_bot_token_env.as_deref(),
            DEFAULT_ALERT_TG_BOT_TOKEN_ENV,
        )
    }

    /// Resolve the webhook bearer secret from the environment
    /// (variable named by `alert_webhook_secret_env`, default
    /// `RELVO_ALERT_WEBHOOK_SECRET`); same discipline as
    /// [`Self::alert_tg_bot_token`].
    #[must_use]
    pub fn alert_webhook_secret(&self) -> Option<relvo_crypto::Zeroizing<String>> {
        Self::alert_secret_from_env(
            self.alert_webhook_secret_env.as_deref(),
            DEFAULT_ALERT_WEBHOOK_SECRET_ENV,
        )
    }

    /// Inject the same process-local secrets used by the event subscriber.
    pub fn alert_runtime(
        &self,
    ) -> axum::Extension<std::sync::Arc<relvo_panel_core::routes::sessions::alerts::AlertRuntime>>
    {
        axum::Extension(std::sync::Arc::new(
            relvo_panel_core::routes::sessions::alerts::AlertRuntime::new(
                self.alert_tg_bot_token(),
                self.alert_webhook_secret(),
            ),
        ))
    }

    fn alert_secret_from_env(
        configured_name: Option<&str>,
        default_name: &str,
    ) -> Option<relvo_crypto::Zeroizing<String>> {
        let name = configured_name
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(default_name);
        std::env::var(name)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(relvo_crypto::Zeroizing::new)
    }
}

/// Normalize/validate a secret base path: `""` (root) or
/// `/seg/seg` where each segment is `[A-Za-z0-9._-]+` and not
/// `.`/`..`. No trailing slash, no `//`, no backslash, no query.
pub fn validate_secret_base_path(path: &str) -> anyhow::Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    if !path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains(char::is_whitespace)
        || path.len() > 128
    {
        anyhow::bail!("invalid secret_base_path: {path:?}");
    }
    for segment in path.trim_start_matches('/').split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            anyhow::bail!("invalid secret_base_path segment: {segment:?}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_loopback() {
        let config = Config::default();
        config.validate().expect("defaults valid");
        assert_eq!(config.listen.ip().to_string(), "127.0.0.1");
        assert_eq!(config.effective_agent_endpoints(), Vec::<String>::new());
    }

    #[test]
    fn previous_mount_only_applies_to_the_private_listener() {
        let mut config = Config {
            panel_domain: "panel.example.com".into(),
            private_control_previous_base_path: Some("/previous".into()),
            ..Config::default()
        };
        assert!(config.validate().is_err());
        config.private_control_listen = Some("127.0.0.1:9100".parse().expect("listen address"));
        config.validate().expect("valid migration");
        assert_eq!(
            config.effective_agent_endpoints(),
            vec!["wss://panel.example.com:9100/agent-ws".to_owned()]
        );
        config.private_control_previous_base_path = Some("/bad/{*path}".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn valid_toml_parses() {
        let config = Config::from_toml(
            "listen = \"127.0.0.1:9090\"\n\
             secret_base_path = \"/hidden-panel\"\n\
             database_path = \"/var/lib/relvo/panel.db\"\n\
             panel_domain = \"panel.example.com\"\n\
             [acme]\n\
             enabled = false\n",
        )
        .expect("parse");
        assert_eq!(config.secret_base_path, "/hidden-panel");
        assert_eq!(config.effective_agent_endpoints(), Vec::<String>::new());
        assert_eq!(
            config.effective_secret_dir(),
            PathBuf::from("/var/lib/relvo/secrets")
        );
        assert_eq!(
            config.database_url(),
            "sqlite:///var/lib/relvo/panel.db?mode=rwc"
        );
    }

    #[test]
    fn unknown_field_is_rejected() {
        let err = Config::from_toml("nope = true\n").expect_err("must reject");
        assert!(
            err.to_string().contains("invalid panel configuration"),
            "{err}"
        );
    }

    #[test]
    fn bad_secret_paths_are_rejected() {
        for bad in [
            "hidden", "/hidden/", "//hidden", "/a//b", "/a/../b", "/a b", "/a?x", "/a\\b",
        ] {
            let text = format!("secret_base_path = {bad:?}\n");
            assert!(
                Config::from_toml(&text).is_err(),
                "secret path {bad:?} must be rejected"
            );
        }
        for good in ["", "/x", "/a-b_c.d/e2"] {
            validate_secret_base_path(good).expect("valid secret path");
        }
    }

    #[test]
    fn tls_pairing_and_acme_gates() {
        assert!(Config::from_toml("tls_cert_path = \"/tmp/cert.pem\"\n").is_err());
        assert!(
            Config::from_toml("[acme]\nenabled = true\n").is_err(),
            "acme enabled without a domain must fail"
        );
        let config = Config::from_toml(
            "[acme]\nenabled = true\ndomains = [\"panel.example.com\"]\nemail = \"ops@example.com\"\n",
        )
        .expect("acme config parses");
        assert!(config.acme.enabled);
    }

    #[test]
    fn upstream_requires_https_and_pins() {
        let pin = "a".repeat(64);
        // http upstream refused outright (even with a pin).
        let http = format!(
            "pkg_upstream_url = \"http://mirror.example.com\"\n[pkg_upstream_sha256]\n\"relvo-agent\" = \"{pin}\"\n"
        );
        assert!(Config::from_toml(&http).is_err(), "http upstream must fail");
        // https without pins refused (no trust anchor).
        assert!(
            Config::from_toml("pkg_upstream_url = \"https://mirror.example.com\"\n").is_err(),
            "upstream without pins must fail"
        );
        // https + well-formed pin parses and lands in the map.
        let https = format!(
            "pkg_upstream_url = \"https://mirror.example.com\"\n[pkg_upstream_sha256]\n\"relvo-agent\" = \"{pin}\"\n"
        );
        let config = Config::from_toml(&https).expect("https+pins parses");
        assert_eq!(config.pkg_upstream_sha256["relvo-agent"], pin);
        // Malformed pins refused.
        let bad_pin = "pkg_upstream_url = \"https://mirror.example.com\"\n[pkg_upstream_sha256]\n\"relvo-agent\" = \"xyz\"\n";
        assert!(Config::from_toml(bad_pin).is_err(), "short pin must fail");
        let bad_name = format!(
            "pkg_upstream_url = \"https://mirror.example.com\"\n[pkg_upstream_sha256]\n\"../evil\" = \"{pin}\"\n"
        );
        assert!(
            Config::from_toml(&bad_name).is_err(),
            "traversal pin name must fail"
        );
        // public_base_url scheme gate.
        assert!(Config::from_toml("public_base_url = \"panel.example.com\"\n").is_err());
        assert!(Config::from_toml("public_base_url = \"https://panel.example.com/h\"\n").is_ok());
    }
}
