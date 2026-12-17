use std::{
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize},
    path::Path,
};

use anyhow::{Context, Result, anyhow, ensure};
use ipnet::IpNet;
use relvo_cli::{memory::MemoryProfile, parse_operator_toml, trust::TrustConfig};
use relvo_core::ResolvedHop;
use relvo_core::guard::SourceIpPolicy;
use relvo_core::udp::UdpProxyConfig;
use relvo_transport::TunnelEndpoint;
use relvo_transport::proxy_proto::ProxyProtoMode;
use relvo_transport::registry::validate_builtin_address;
use serde::{Deserialize, de::DeserializeOwned};
use toml::Table;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub local_node: Uuid,
    #[serde(default)]
    pub trust: TrustConfig,
    /// Global UDP listener queue count (`SO_REUSEPORT` workers). The engine
    /// fixes this for the manager lifetime, so it lives at the top level
    /// rather than per rule. Absent keeps the memory-profile budget.
    #[serde(default)]
    pub udp_workers: Option<usize>,
    pub rules: Vec<Table>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: Uuid,
    pub listen: SocketAddr,
    pub listen_port_end: Option<u16>,
    #[serde(default)]
    pub port_map_mode: Mapping,
    pub target_host: String,
    pub target_port: NonZeroU16,
    pub protocol: String,
    #[serde(default)]
    pub hops: Vec<Table>,
    /// Optional per-rule connection guard limits. Absent fields stay unbounded,
    /// matching the previous default behaviour.
    #[serde(default)]
    pub guard: GuardRuleConfig,
    /// Optional TCP idle timeout in seconds. Absent means no idle timeout,
    /// matching the previous default behaviour. Zero is rejected.
    #[serde(default)]
    pub idle_timeout_secs: Option<NonZeroU64>,
    /// Optional first-packet peek switches. Absent fields stay disabled,
    /// matching the previous default behaviour.
    #[serde(default)]
    pub peek: PeekRuleConfig,
    /// Client -> target rate limit in bytes/second; `0` (default) is unlimited.
    #[serde(default)]
    pub rate_up_bytes_per_sec: u64,
    /// Target -> client rate limit in bytes/second; `0` (default) is unlimited.
    #[serde(default)]
    pub rate_down_bytes_per_sec: u64,
    /// Burst capacity for the rate buckets; `0` (default) selects the bucket
    /// default. Rejected without a nonzero rate, where it would be ignored.
    #[serde(default)]
    pub rate_burst_bytes: usize,
    /// CIDR or bare-IP allowlist of inbound proxy peers for Proxy Protocol.
    /// Required when `proxy_mode` is not `"off"` (TCP) and when `udp_proxy`
    /// is enabled (UDP). An empty list trusts nobody.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Inbound TCP Proxy Protocol mode: `"off"` (default), `"v1"`, `"v2"`,
    /// or `"auto"`. Any other value is rejected at startup.
    #[serde(default)]
    pub proxy_mode: ProxyMode,
    /// Require a PROXY v2 header on each UDP datagram from `trusted_proxies`.
    /// Maps to `UdpProxyConfig { trusted_proxies: Some(..), send_v2: false }`;
    /// the standalone binary only dials direct UDP upstreams, so it never
    /// wraps outbound datagrams. Absent/false accepts direct datagrams.
    #[serde(default)]
    pub udp_proxy: bool,
    /// Share a single authenticated RV `UdpMux` stream for this UDP rule.
    #[serde(default)]
    pub udp_mux: bool,
    /// Allow private/LAN targets for this rule (SSRF guard opt-in).
    /// Default false blocks private targets; only enable per rule where the
    /// operator intentionally forwards to a LAN address (e.g. bench DNAT).
    #[serde(default)]
    pub allow_private_lan: bool,
}

/// Per-rule guard limits mirroring `relvo_core::guard::GuardConfig`.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardRuleConfig {
    pub max_concurrent: Option<NonZeroU32>,
    #[serde(default)]
    pub max_concurrent_per_ip: Option<NonZeroU32>,
}

/// Per-rule first-packet peek switches mirroring `relvo_core::peek::PeekPolicy`,
/// plus `peek_for_sni` (parse the `ClientHello` before dialing so the SNI can
/// participate in route selection).
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // operator flag mirror, one field per switch
pub struct PeekRuleConfig {
    #[serde(default)]
    pub block_bt: bool,
    #[serde(default)]
    pub block_plain_http: bool,
    #[serde(default)]
    pub allow_http_websocket: bool,
    #[serde(default)]
    pub require_tls: bool,
    #[serde(default)]
    pub reject_empty_sni: bool,
    #[serde(default)]
    pub peek_for_sni: bool,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    #[default]
    Off,
    V1,
    V2,
    Auto,
}

impl From<ProxyMode> for ProxyProtoMode {
    fn from(value: ProxyMode) -> Self {
        match value {
            ProxyMode::Off => Self::Off,
            ProxyMode::V1 => Self::V1Only,
            ProxyMode::V2 => Self::V2Only,
            ProxyMode::Auto => Self::AutoAccept,
        }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mapping {
    #[default]
    PortToPort,
    #[serde(rename = "range_1_to_1")]
    Range1To1,
}

impl From<Mapping> for relvo_proto::v1::PortMapMode {
    fn from(value: Mapping) -> Self {
        match value {
            Mapping::PortToPort => Self::PortToPort,
            Mapping::Range1To1 => Self::Range1To1,
        }
    }
}

/// Parses `trusted_proxies` entries (CIDR or bare IP) into canonical networks.
/// Acceptance is anchored to the shared `SourceIpPolicy` parser (the single
/// source of truth for operator CIDRs, including IPv4-mapped IPv6 networks);
/// the mapped-network conversion below only materializes the same networks,
/// because the policy does not expose its parsed list.
pub fn parse_trusted_proxies(entries: &[String]) -> Result<Vec<IpNet>> {
    SourceIpPolicy::parse(entries, &[])
        .map_err(|error| anyhow!("invalid trusted_proxies entry: {error}"))?;
    entries
        .iter()
        .map(|entry| {
            let network: IpNet = if entry.contains('/') {
                entry
                    .parse()
                    .map_err(|_| anyhow!("invalid trusted_proxies entry {entry:?}"))?
            } else {
                let ip: IpAddr = entry
                    .parse()
                    .map_err(|_| anyhow!("invalid trusted_proxies entry {entry:?}"))?;
                IpNet::from(ip)
            };
            canonical_proxy_network(network, entry)
        })
        .collect()
}

fn canonical_proxy_network(network: IpNet, entry: &str) -> Result<IpNet> {
    if let IpNet::V6(v6) = network
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.network().to_ipv4_mapped()
    {
        return IpNet::new(IpAddr::V4(v4), v6.prefix_len() - 96)
            .map_err(|_| anyhow!("invalid trusted_proxies entry {entry:?}"));
    }
    Ok(network)
}

/// Builds the engine `UdpProxyConfig` for one rule. `udp_proxy = true`
/// requires a non-empty trust list (an empty list would silently trust
/// nobody yet look enabled). A nonempty trust list on a UDP-bearing rule
/// without the switch is likewise rejected instead of being silently
/// dropped for UDP; TCP-only rules may carry the list for `proxy_mode`.
pub fn udp_proxy_config(
    rule_carries_udp: bool,
    udp_proxy: bool,
    trusted_proxies: Vec<IpNet>,
) -> Result<UdpProxyConfig> {
    if udp_proxy {
        ensure!(
            !trusted_proxies.is_empty(),
            "udp_proxy requires at least one trusted_proxies entry"
        );
        return Ok(UdpProxyConfig {
            trusted_proxies: Some(trusted_proxies),
            send_v2: false,
        });
    }
    ensure!(
        !rule_carries_udp || trusted_proxies.is_empty(),
        "trusted_proxies on a UDP rule requires udp_proxy = true"
    );
    Ok(UdpProxyConfig::default())
}

/// Resolves the global UDP worker count: the explicit operator value when
/// present, otherwise the memory-profile budget. Zero is a startup error.
pub fn effective_udp_workers(
    configured: Option<usize>,
    budget: NonZeroUsize,
) -> Result<NonZeroUsize> {
    match configured {
        None => Ok(budget),
        Some(workers) => {
            NonZeroUsize::new(workers).ok_or_else(|| anyhow!("udp_workers must be at least 1"))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hop {
    node_id: Uuid,
    scheme: String,
    endpoint: String,
    via_endpoint: Option<String>,
    server_name: Option<String>,
    pinned_spki_sha256: Option<String>,
}

// Require a table before decoding a struct, which Serde can also decode positionally.
pub fn decode<T: DeserializeOwned>(row: Table) -> Result<T> {
    row.try_into().map_err(|_| anyhow!("invalid rule or hop"))
}

pub fn load(path: &Path, profile: MemoryProfile) -> Result<Config> {
    // Bound the TOML parse as well as the read. The decoded tables can be
    // substantially larger than the operator's source on small hosts.
    let max_mib: u64 = match profile {
        MemoryProfile::Low => 1,
        MemoryProfile::Standard => 4,
    };
    let file = File::open(path).context("opening configuration file")?;
    let mut reader = file.take(max_mib * 1024 * 1024 + 1);
    // The file may carry credential paths and trust material references;
    // hold it zeroized for the whole parse.
    let mut text = Zeroizing::new(String::new());
    reader.read_to_string(&mut text)?;
    ensure!(reader.limit() != 0, "configuration exceeds {max_mib} MiB");
    let config: Config = parse_operator_toml(&text)?;
    ensure!(!config.rules.is_empty(), "at least one rule is required");
    Ok(config)
}

pub fn resolve_hop(index: u32, row: Table) -> Result<ResolvedHop> {
    let hop: Hop = decode(row)?;
    let identity = hop.server_name.is_some() || hop.pinned_spki_sha256.is_some();
    ensure!(index == 0 || !identity, "later-hop TLS override in RV v1");
    let endpoint = TunnelEndpoint {
        scheme: hop.scheme,
        endpoint: hop.endpoint,
        via_endpoint: hop.via_endpoint,
        server_name: hop.server_name,
        pinned_spki_sha256: hop.pinned_spki_sha256,
        auth_credential: None,
        pro_extensions: std::collections::HashMap::new(),
    };
    validate_builtin_address(&endpoint).map_err(|_| anyhow!("invalid hop address or identity"))?;
    Ok(ResolvedHop {
        hop_index: index,
        node_id: hop.node_id,
        scheme: endpoint.scheme,
        endpoint: endpoint.endpoint,
        via_endpoint: endpoint.via_endpoint,
        server_name: endpoint.server_name,
        pinned_spki_sha256: endpoint.pinned_spki_sha256,
        tunnel_credential: None,
        grant: None,
        pro_extensions: endpoint.pro_extensions,
    })
}

#[cfg(test)]
mod scale_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_documented_rule_config() {
        let rule = |extra: &str| {
            toml::from_str::<RuleConfig>(&format!(
                r#"
            id = "11111111-1111-1111-1111-111111111111"
            listen = "127.0.0.1:3210"
            target_host = "example.org"
            target_port = 443
            protocol = "tcp"
            {extra}"#
            ))
        };
        assert_eq!(
            ProxyProtoMode::from(rule("").unwrap().proxy_mode),
            ProxyProtoMode::Off
        );
        for (name, mode) in [
            ("off", ProxyProtoMode::Off),
            ("v1", ProxyProtoMode::V1Only),
            ("v2", ProxyProtoMode::V2Only),
            ("auto", ProxyProtoMode::AutoAccept),
        ] {
            assert_eq!(
                ProxyProtoMode::from(rule(&format!("proxy_mode = '{name}'")).unwrap().proxy_mode),
                mode
            );
        }
        for name in ["v1_only", "v2_only", "auto_accept", "v3", ""] {
            assert!(rule(&format!("proxy_mode = '{name}'")).is_err());
        }
        for name in ["port_to_port", "range_1_to_1"] {
            assert!(rule(&format!("port_map_mode = '{name}'")).is_ok());
        }
        for name in ["N:1", "1:1"] {
            assert!(rule(&format!("port_map_mode = '{name}'")).is_err());
        }
        assert!(rule("rate_up_bps = 100").is_err());
        assert!(rule("rate_up_bytes_per_sec = 100").is_ok());
    }

    #[test]
    fn trusted_proxies_parse_cidr_bare_ip_and_mapped_networks() {
        let parsed = parse_trusted_proxies(&[
            "10.0.0.0/8".to_owned(),
            "192.0.2.1".to_owned(),
            "::ffff:172.16.0.0/104".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                "10.0.0.0/8".parse::<IpNet>().unwrap(),
                "192.0.2.1/32".parse::<IpNet>().unwrap(),
                "172.0.0.0/8".parse::<IpNet>().unwrap(),
            ]
        );
        assert_eq!(parse_trusted_proxies(&[]).unwrap(), [] as [IpNet; 0]);
        for invalid in ["bogus", "10.0.0.0/33", "", "999.0.0.0/8"] {
            let error = parse_trusted_proxies(&[invalid.to_owned()]).unwrap_err();
            assert!(
                error.to_string().contains("trusted_proxies"),
                "{invalid}: {error}"
            );
        }
    }

    #[test]
    fn udp_proxy_config_requires_trust_list_and_never_silently_drops_it() {
        let trusted = vec!["127.0.0.0/8".parse::<IpNet>().unwrap()];
        let enabled = udp_proxy_config(true, true, trusted.clone()).unwrap();
        assert_eq!(enabled.trusted_proxies, Some(trusted.clone()));
        assert!(!enabled.send_v2);
        // Enabled without any trusted proxy is a startup error, not a no-op.
        assert!(udp_proxy_config(true, true, vec![]).is_err());
        // A trust list on a UDP rule without the switch must not vanish.
        assert!(udp_proxy_config(true, false, trusted.clone()).is_err());
        // TCP-only rules may carry the list for proxy_mode alone.
        let tcp_only = udp_proxy_config(false, false, trusted).unwrap();
        assert_eq!(tcp_only.trusted_proxies, None);
        let plain = udp_proxy_config(true, false, vec![]).unwrap();
        assert_eq!(plain.trusted_proxies, None);
    }

    #[test]
    fn effective_udp_workers_falls_back_to_budget_and_rejects_zero() {
        let budget = NonZeroUsize::new(4).unwrap();
        assert_eq!(effective_udp_workers(None, budget).unwrap(), budget);
        assert_eq!(
            effective_udp_workers(Some(2), budget).unwrap(),
            NonZeroUsize::new(2).unwrap()
        );
        let error = effective_udp_workers(Some(0), budget).unwrap_err();
        assert!(error.to_string().contains("udp_workers"), "{error}");
    }
}
