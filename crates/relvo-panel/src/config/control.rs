//! Control-plane URLs are derived from the configured authority, never
//! from a request Host header. Validation and enrollment use one parser.
use super::{Authority, Config, SocketAddr};

impl Config {
    /// The public and private transports may share a DNS name, never a port.
    /// Each advertised address can use an externally forwarded port.
    pub(in crate::config) fn private_control_endpoints(
        &self,
        addr: SocketAddr,
    ) -> anyhow::Result<Vec<String>> {
        let public = Authority::parse(&self.panel_domain)?;
        self.check_public_https_base(&public)?;
        if public.host.ends_with(".node.relvo.internal") {
            anyhow::bail!("panel_domain cannot be an assigned node identity");
        }
        if addr.port() == 0
            || addr.port() == self.listen.port()
            || (self.acme.enabled && addr.port() == self.challenge_listener()?.port())
        {
            anyhow::bail!("private_control_listen requires a distinct nonzero port");
        }
        let path = format!("{}/agent-ws", self.secret_base_path);
        anyhow::ensure!(
            self.agent_endpoints.len() <= relvo_proto::MAX_CONTROL_ENDPOINTS,
            "too many private control addresses"
        );
        let mut endpoints = Vec::new();
        let mut append = |mut control: Authority| -> anyhow::Result<()> {
            control.host = self.control_host(&control.host, control.port.unwrap_or(443))?;
            let url = format!("wss://{}{path}", control.display());
            anyhow::ensure!(
                !endpoints.contains(&url),
                "duplicate private control address"
            );
            endpoints.push(url);
            Ok(())
        };
        if self.agent_endpoints.is_empty() {
            append(Authority {
                host: public.host,
                port: Some(addr.port()),
            })?;
        }
        for endpoint in &self.agent_endpoints {
            let raw = endpoint
                .strip_prefix("wss://")
                .and_then(|s| s.strip_suffix(&path))
                .ok_or_else(|| anyhow::anyhow!("expected wss://<agent_host>:<port>{path}"))?;
            append(Authority::parse(raw)?)?;
        }
        Ok(endpoints)
    }

    /// Web settings (when present) replace this explicit listener at boot.
    /// A public web address alone never enables a control endpoint.
    #[must_use]
    pub fn effective_agent_endpoints(&self) -> Vec<String> {
        self.private_control_listen
            .and_then(|addr| self.private_control_endpoints(addr).ok())
            .unwrap_or_default()
    }

    /// Accept bare IPv4, IPv6 or DNS only. Never accept ports, user info or paths.
    pub(crate) fn control_host(&self, value: &str, port: u16) -> anyhow::Result<String> {
        let public = Authority::parse(&self.panel_domain)?;
        self.check_public_https_base(&public)?;
        let raw = value.trim();
        let name = if let Ok(ip) = raw.parse::<std::net::Ipv6Addr>() {
            ip.to_string()
        } else {
            let authority = Authority::parse(raw)?;
            anyhow::ensure!(authority.port.is_none(), "set the port separately");
            authority.host
        };
        anyhow::ensure!(
            !name.ends_with(".node.relvo.internal"),
            "reserved node name"
        );
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            let ip = ip.to_canonical();
            anyhow::ensure!(
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast()),
                "invalid host"
            );
        }
        anyhow::ensure!(
            port != 0
                && port != self.listen.port()
                && port != public.port.unwrap_or(443)
                && (!self.acme.enabled
                    || (port != 80 && port != self.challenge_listener()?.port())),
            "Agent port conflicts with the web listener or ACME"
        );
        Ok(name)
    }
}
