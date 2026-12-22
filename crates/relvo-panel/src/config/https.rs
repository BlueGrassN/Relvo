//! HTTPS transport selection. Only configured authorities are used here; request
//! headers, certificate metadata and the ACME directory are never binding inputs.
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{AcmeConfig, Config};

#[path = "control.rs"]
mod control;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum TlsTermination {
    #[default]
    Auto,
    External,
}

const MAX_NAMES: usize = 100;

struct Authority {
    host: String,
    port: Option<u16>,
}

impl Authority {
    fn parse(input: &str) -> anyhow::Result<Self> {
        // Parse as an authority, not a URL: never discard unexpected credentials,
        // paths, whitespace, wildcard prefixes, percent escapes or query strings.
        if input.is_empty() || input.contains(['@', '/', '\\', '#', '?', '%']) {
            anyhow::bail!("panel_domain must be a bare hostname or host:port");
        }
        if let Some(rest) = input.strip_prefix('[') {
            let (ip, end) = rest
                .split_once(']')
                .ok_or_else(|| anyhow::anyhow!("invalid bracketed IPv6 panel_domain"))?;
            let ip = ip.parse::<std::net::Ipv6Addr>()?;
            let port = if end.is_empty() {
                None
            } else {
                Some(port(end.strip_prefix(':').ok_or_else(|| {
                    anyhow::anyhow!("invalid suffix after IPv6 panel_domain")
                })?)?)
            };
            return Ok(Self {
                host: ip.to_string(),
                port,
            });
        }
        let (name, port) = if let Some((name, value)) = input.rsplit_once(':') {
            (name, Some(port(value)?))
        } else {
            (input, None)
        };
        let host = if let Ok(ip) = name.parse::<std::net::Ipv4Addr>() {
            ip.to_string()
        } else {
            dns_name(name)?
        };
        Ok(Self { host, port })
    }

    fn display(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            None | Some(443) => host,
            Some(p) => format!("{host}:{p}"),
        }
    }

    fn local(&self) -> bool {
        self.host == "localhost"
            || self.host.ends_with(".localhost")
            || self
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback())
    }
}

fn port(input: &str) -> anyhow::Result<u16> {
    let p = input.parse::<u16>()?;
    if p == 0 || !input.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!("panel_domain port must be in 1..65535");
    }
    Ok(p)
}

fn dns_name(input: &str) -> anyhow::Result<String> {
    if input.starts_with("*.") {
        anyhow::bail!(
            "wildcard ACME domains require DNS-01; use a named host, manual certificate or external TLS"
        );
    }
    let name = input.strip_suffix('.').unwrap_or(input);
    if name.is_empty()
        || name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || name
            .split('.')
            .next_back()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
    {
        anyhow::bail!("invalid DNS hostname (use ASCII or IDNA A-labels)");
    }
    let lower = name.to_ascii_lowercase();
    // URL consumers canonicalize legacy numeric authorities (e.g. hexadecimal
    // IPv4). They are not DNS names and must not be bound/ordered as such.
    let url = reqwest::Url::parse(&format!("https://{lower}/"))?;
    if url.host_str() != Some(lower.as_str()) {
        anyhow::bail!("ambiguous numeric or noncanonical DNS hostname");
    }
    Ok(lower)
}

impl Config {
    /// Apply the configured transport options, without implicitly enabling TLS
    /// for Community installations that historically set only a display domain.
    pub(super) fn prepare_explicit_https(&mut self) -> anyhow::Result<()> {
        if self.acme.enabled && (self.tls_cert_path.is_some() || self.tls_key_path.is_some()) {
            anyhow::bail!("configure either tls_cert_path/tls_key_path or acme.enabled, not both");
        }
        if self.tls_termination == TlsTermination::External {
            self.validate_external()?;
        }
        if !self.acme.enabled && self.tls_termination != TlsTermination::External {
            return Ok(());
        }
        let mut bound = None;
        if !self.panel_domain.is_empty() {
            let auth = Authority::parse(&self.panel_domain)?;
            self.panel_domain = auth.display();
            self.check_public_https_base(&auth)?;
            bound = Some(auth.host);
        }
        if self.acme.enabled {
            self.select_acme_names(bound.as_deref(), false)?;
            self.challenge_listener()?;
        }
        Ok(())
    }

    /// Choose secure public transport for an edition with a configured business
    /// domain binding. Returns true only for implicitly enabled ACME: before any
    /// fresh order, the caller must establish that the binding was approved.
    pub fn prepare_bound_https(&mut self) -> anyhow::Result<bool> {
        self.prepare_explicit_https()?;
        if self.panel_domain.is_empty() {
            return Ok(false);
        }
        let auth = Authority::parse(&self.panel_domain)?;
        self.panel_domain = auth.display();
        if auth.local() {
            return Ok(false);
        }
        self.check_public_https_base(&auth)?;
        if self.tls_termination == TlsTermination::External
            || self.tls_cert_path.is_some()
            || self.acme.enabled
        {
            return Ok(false);
        }
        // The public URL is independent of the TLS termination mode.
        if !auth.host.contains('.') || auth.host.parse::<IpAddr>().is_ok() {
            anyhow::bail!(
                "automatic HTTPS requires a DNS business domain; configure a manual certificate or external TLS for an IP or single-label name"
            );
        }
        if auth.port == Some(80) {
            anyhow::bail!(
                "HTTP-01 uses public TCP 80; select a separate public HTTPS port (normally 443)"
            );
        }
        self.select_acme_names(Some(&auth.host), true)?;
        self.challenge_listener()?;
        self.acme.enabled = true;
        Ok(true)
    }

    /// Canonical TLS name without an optional public port.
    pub(crate) fn tls_name(&self) -> anyhow::Result<Option<String>> {
        if self.panel_domain.is_empty() {
            return Ok(None);
        }
        Ok(Some(Authority::parse(&self.panel_domain)?.host))
    }

    fn select_acme_names(&mut self, bound: Option<&str>, binding_only: bool) -> anyhow::Result<()> {
        self.acme.normalize_names()?;
        if let Some(host) = bound {
            if host.parse::<IpAddr>().is_ok() {
                anyhow::bail!(
                    "HTTP-01 DNS provisioning requires a DNS hostname, not an IP literal"
                );
            }
            if self.acme.domains.is_empty() {
                self.acme.domains.push(host.to_owned());
            } else if !self.acme.domains.iter().any(|name| name == host)
                || (binding_only && self.acme.domains.len() != 1)
            {
                anyhow::bail!(
                    "acme.domains must cover the configured panel_domain; implicit orders may contain only that bound hostname"
                );
            }
        }
        self.acme.validate()?;
        Ok(())
    }

    fn validate_external(&self) -> anyhow::Result<()> {
        if self.acme.enabled || self.tls_cert_path.is_some() || self.tls_key_path.is_some() {
            anyhow::bail!(
                "tls_termination = external conflicts with native ACME or a TLS key pair"
            );
        }
        if self.panel_domain.is_empty() {
            anyhow::bail!("external TLS requires panel_domain");
        }
        if !self.listen.ip().to_canonical().is_loopback() {
            anyhow::bail!(
                "external TLS requires a loopback application listen address behind a trusted HTTPS reverse proxy"
            );
        }
        Ok(())
    }

    fn check_public_https_base(&self, auth: &Authority) -> anyhow::Result<()> {
        let Some(base) = self.public_base_url.as_deref() else {
            return Ok(());
        };
        let raw = base
            .strip_prefix("https://")
            .ok_or_else(|| anyhow::anyhow!("a bound public_base_url must use https://"))?;
        let (authority, path) = raw
            .split_once('/')
            .map_or((raw, ""), |(authority, path)| (authority, path));
        if Authority::parse(authority)?.display() != auth.display() {
            anyhow::bail!("public_base_url authority must match panel_domain");
        }
        let public_path = path.strip_suffix('/').unwrap_or(path);
        if public_path != self.secret_base_path.trim_start_matches('/')
            || raw.contains(['?', '#', '\\'])
            || raw.contains("//")
        {
            anyhow::bail!("public_base_url path must match secret_base_path");
        }
        Ok(())
    }

    /// HTTP-01 uses public TCP 80, TLS-ALPN-01 uses public TCP 443.
    /// Local binds can instead receive forwarded connections.
    pub fn challenge_listener(&self) -> anyhow::Result<SocketAddr> {
        if self.acme.challenge == super::AcmeChallenge::TlsAlpn01 {
            return Ok(self.acme.challenge_listen.unwrap_or(self.listen));
        }
        let addr = self
            .acme
            .challenge_listen
            .unwrap_or_else(|| SocketAddr::new(self.listen.ip(), 80));
        if addr.port() != 0
            && addr.port() == self.listen.port()
            && (addr.ip() == self.listen.ip()
                || addr.ip().is_unspecified()
                || self.listen.ip().is_unspecified())
        {
            anyhow::bail!(
                "acme.challenge_listen must be separate from the TLS application listen address"
            );
        }
        Ok(addr)
    }
}

impl AcmeConfig {
    fn normalize_names(&mut self) -> anyhow::Result<()> {
        if self.domains.len() > MAX_NAMES {
            anyhow::bail!("too many ACME domains");
        }
        let mut names = self
            .domains
            .iter()
            .map(|s| dns_name(s))
            .collect::<anyhow::Result<Vec<_>>>()?;
        names.sort();
        names.dedup();
        self.domains = names;
        Ok(())
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.domains.len() > MAX_NAMES {
            anyhow::bail!("too many ACME domains");
        }
        for name in &self.domains {
            dns_name(name)?;
        }
        if self.enabled && self.domains.is_empty() {
            anyhow::bail!("ACME requires panel_domain or an explicit list of domains");
        }
        if let Some(email) = &self.email
            && (!email.contains('@')
                || email.len() > 254
                || email.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            anyhow::bail!("acme.email must be a valid contact email");
        }
        if self.directory_ca_cert.is_some() && self.directory_url.is_none() {
            anyhow::bail!("a private ACME root requires an explicit acme.directory_url");
        }
        if let Some(url) = &self.directory_url {
            let url = reqwest::Url::parse(url)?;
            if url.scheme() != "https"
                || !url.has_host()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                anyhow::bail!(
                    "acme.directory_url must be an https URL without credentials or fragment"
                );
            }
        }
        Ok(())
    }
}
