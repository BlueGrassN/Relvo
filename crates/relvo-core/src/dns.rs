use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_resolver::config::LookupIpStrategy;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::{ResolverBuilder, TokioResolver};
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use moka::Expiry;
use moka::future::Cache;
pub use relvo_proto::v1::DnsPolicy;
use tokio::sync::{Mutex, OnceCell};

/// Canonical cache/lookup key for a target host: one trailing root dot is
/// removed and ASCII case is folded. This is the single normalization used by
/// both `valid_target_host` and the resolver cache, so spellings such as
/// `Relay.Example.COM.` and `relay.example.com` share one cache entry.
#[must_use]
pub fn normalize_target_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Checks standalone target syntax without resolving or rewriting the host.
/// Accepts bare IP literals or ASCII letters, digits and hyphens in DNS labels,
/// with an optional final root dot. Supply internationalized names as A-labels.
#[must_use]
pub fn valid_target_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }

    let normalized = normalize_target_host(host);
    let name = normalized.as_str();
    // Wire length is name.len() plus the first label's length octet and the final root octet.
    if name.len() > 253 {
        return false;
    }
    let labels = name.split('.');
    // Legacy IPv4 spellings have one to four decimal, octal or hexadecimal components.
    let ip_like = labels.clone().count() <= 4
        && labels.clone().all(|label| match label.as_bytes() {
            [b'0', b'x' | b'X', hex @ ..] => hex.iter().all(u8::is_ascii_hexdigit),
            decimal => decimal.iter().all(u8::is_ascii_digit),
        });
    if ip_like {
        return false;
    }

    let mut has_a_label = false;
    for label in labels {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        if label
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        {
            has_a_label = true;
            if idna::domain_to_ascii_strict(label).is_err() {
                return false;
            }
        }
    }

    // Bidi applies across the whole name. Ordinary LDH labels may contain internal "--".
    !has_a_label
        || Uts46::new()
            .to_ascii(
                name.as_bytes(),
                AsciiDenyList::STD3,
                Hyphens::CheckFirstLast,
                DnsLength::Ignore,
            )
            .is_ok()
}

/// Async DNS resolver cache with post-DNS SSRF and port-25 checks.
#[derive(Debug, Default)]
pub struct DnsModule;

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("could not initialize the DNS resolver")]
    ResolverConfig(#[source] NetError),
    #[error("DNS lookup failed")]
    LookupFailed(#[source] Arc<NetError>),
    #[error("DNS lookup returned no IP addresses")]
    NoAddresses,
    #[error("no resolved address matches the requested address family")]
    NoAddressesForPolicy,
    #[error("all resolved addresses were blocked by SSRF policy")]
    AllAddressesBlockedBySsrf,
    #[error("outbound port 25 is blocked")]
    Port25Blocked,
    #[error("destination port 0 is invalid")]
    ZeroDestinationPort,
    #[error("invalid target host")]
    InvalidTargetHost,
}

#[derive(Clone)]
struct CachedAddresses {
    ips: Arc<[IpAddr]>,
    expires_at: Instant,
}

struct DnsExpiry;

impl Expiry<String, CachedAddresses> for DnsExpiry {
    fn expire_after_create(
        &self,
        _host: &String,
        result: &CachedAddresses,
        created_at: Instant,
    ) -> Option<Duration> {
        Some(result.expires_at.saturating_duration_since(created_at))
    }
}

/// Resolves egress destinations using system DNS configuration and caches raw
/// candidates up to their DNS expiry. Each caller's policy is applied anew.
pub struct DnsResolver {
    resolver: OnceCell<TokioResolver>,
    config_error: Mutex<Option<(Instant, NetError)>>,
    addresses: Cache<String, CachedAddresses>,
}

impl DnsResolver {
    pub fn new() -> Result<Self, DnsError> {
        let builder = TokioResolver::builder_tokio().map_err(DnsError::ResolverConfig)?;
        Self::from_builder(builder)
    }

    /// Agents can resume signed IP-only forwarding before the host has
    /// provisioned DNS. Read the host configuration on the first hostname.
    /// No alternate upstream is contacted when that configuration is absent.
    #[must_use]
    pub fn deferred_system() -> Self {
        Self::with_resolver(None)
    }

    fn with_resolver(resolver: Option<TokioResolver>) -> Self {
        Self {
            resolver: OnceCell::new_with(resolver),
            config_error: Mutex::new(None),
            addresses: Cache::builder()
                .max_capacity(4096)
                .expire_after(DnsExpiry)
                .build(),
        }
    }

    /// Uses a configured upstream resolver with the same destination checks.
    pub fn from_builder(builder: ResolverBuilder<TokioRuntimeProvider>) -> Result<Self, DnsError> {
        Self::build(builder)
            .map(|resolver| Self::with_resolver(Some(resolver)))
            .map_err(DnsError::ResolverConfig)
    }

    fn build(
        mut builder: ResolverBuilder<TokioRuntimeProvider>,
    ) -> Result<TokioResolver, NetError> {
        // Query both families so a forbidden answer in one family cannot
        // mask a usable answer in the other.
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        builder.build()
    }

    async fn configured(&self) -> Result<&TokioResolver, DnsError> {
        self.resolver
            .get_or_try_init(|| async {
                // A burst of first connections shares one file read. Rate-limit
                // failed initialization while the host network is coming up.
                let mut failure = self.config_error.lock().await;
                if let Some((at, error)) = &*failure
                    && at.elapsed() < Duration::from_secs(5)
                {
                    return Err(DnsError::ResolverConfig(error.clone()));
                }
                let result = tokio::task::spawn_blocking(|| {
                    TokioResolver::builder_tokio().and_then(Self::build)
                })
                .await
                .unwrap_or_else(|error| Err(std::io::Error::other(error).into()));
                *failure = result
                    .as_ref()
                    .err()
                    .map(|error| (Instant::now(), error.clone()));
                result.map_err(DnsError::ResolverConfig)
            })
            .await
    }

    /// Returns checked socket addresses to connect to directly.
    pub async fn resolve_and_validate(
        &self,
        host: &str,
        port: u16,
        policy: DnsPolicy,
        allow_private_lan: bool,
        block_port_25: bool,
    ) -> Result<Vec<SocketAddr>, DnsError> {
        self.resolve_and_validate_endpoint(host, port, policy, allow_private_lan, block_port_25)
            .await
    }

    /// Endpoint entry point: the single implementation behind
    /// `resolve_and_validate`. Port `0` (always) and port `25` (when
    /// `block_port_25`), invalid target syntax, cloud-metadata addresses and
    /// the special SSRF ranges are all rejected here via the same shared
    /// helpers used by `guard::validate_resolved_endpoint`.
    pub async fn resolve_and_validate_endpoint(
        &self,
        host: &str,
        port: u16,
        policy: DnsPolicy,
        allow_private_lan: bool,
        block_port_25: bool,
    ) -> Result<Vec<SocketAddr>, DnsError> {
        check_port(port, block_port_25)?;
        if !valid_target_host(host) {
            return Err(DnsError::InvalidTargetHost);
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return validate_candidates(&[ip], port, policy, allow_private_lan, block_port_25);
        }

        let host = normalize_target_host(host);
        let resolver = self.configured().await?;
        let result = self
            .addresses
            .try_get_with_by_ref(&host, async {
                let lookup = resolver.lookup_ip(host.as_str()).await?;
                Ok(CachedAddresses {
                    ips: lookup.iter().collect(),
                    expires_at: lookup.valid_until(),
                })
            })
            .await
            .map_err(DnsError::LookupFailed)?;
        validate_candidates(&result.ips, port, policy, allow_private_lan, block_port_25)
    }
}

/// Applies destination policy to IP literals or raw resolver results.
/// Family checks and sorting use the effective IPv4 family of mapped IPv6.
pub fn validate_candidates(
    ips: &[IpAddr],
    port: u16,
    policy: DnsPolicy,
    allow_private_lan: bool,
    block_port_25: bool,
) -> Result<Vec<SocketAddr>, DnsError> {
    check_port(port, block_port_25)?;
    if ips.is_empty() {
        return Err(DnsError::NoAddresses);
    }

    let mut addresses: Vec<_> = ips
        .iter()
        .map(IpAddr::to_canonical)
        .map(|ip| SocketAddr::new(ip, port))
        .collect();

    match policy {
        DnsPolicy::Ipv4Only => addresses.retain(SocketAddr::is_ipv4),
        DnsPolicy::Ipv6Only => addresses.retain(SocketAddr::is_ipv6),
        DnsPolicy::AutoIpv4First => addresses.sort_by_key(SocketAddr::is_ipv6),
        DnsPolicy::AutoIpv6First => addresses.sort_by_key(SocketAddr::is_ipv4),
        DnsPolicy::System | DnsPolicy::Unspecified => {}
    }
    if addresses.is_empty() {
        return Err(DnsError::NoAddressesForPolicy);
    }

    addresses.retain(|addr| !is_ssrf_forbidden_ip(&addr.ip(), allow_private_lan));
    if addresses.is_empty() {
        return Err(DnsError::AllAddressesBlockedBySsrf);
    }

    Ok(addresses)
}

/// Cloud metadata / credential-service addresses. This is the single list
/// shared by DNS filtering and `guard::validate_resolved_endpoint`; entries
/// are blocked in both LAN modes, in particular also when
/// `allow_private_lan` is true (where CGNAT/unique-local allowances would
/// otherwise let `100.100.100.200`, `fd00:ec2::253` and peers through).
/// Azure `WireServer` `168.63.129.16` is a public address, so it is blocked
/// unconditionally here rather than only via the private-LAN branch.
#[must_use]
pub fn is_cloud_metadata_ip(ip: &IpAddr) -> bool {
    const V6: [Ipv6Addr; 4] = [
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), // EC2 IMDS
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023), // EKS Pod Identity
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0253), // AWS VPC IPv6 DNS
        Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254), // GCE metadata
    ];
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip == Ipv4Addr::new(100, 100, 100, 200) // Alibaba Cloud metadata
                || ip == Ipv4Addr::new(168, 63, 129, 16) // Azure WireServer
        }
        IpAddr::V6(ip) => V6.contains(&ip),
    }
}

/// Checks an address after DNS resolution or IP literal parsing. This is the
/// single SSRF implementation shared by DNS candidate filtering and the
/// final guard gate, so the two paths cannot drift apart.
#[must_use]
pub fn is_ssrf_forbidden_ip(ip: &IpAddr, allow_private_lan: bool) -> bool {
    let canonical = ip.to_canonical();
    if is_cloud_metadata_ip(&canonical) {
        return true;
    }
    match canonical {
        IpAddr::V4(ip) => is_forbidden_v4(ip, allow_private_lan),
        IpAddr::V6(ip) => is_forbidden_v6(ip, allow_private_lan),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr, allow_private_lan: bool) -> bool {
    let [first, second, third, ..] = ip.octets();
    first == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || first >= 240 // 240.0.0.0/4 reserved (incl. broadcast above)
        || (first == 192 && second == 0 && third == 0) // 192.0.0.0/24 IETF special
        || (first == 192 && second == 88 && third == 99) // 192.88.99.0/24 deprecated 6to4 relay
        || (first == 192 && second == 0 && third == 2) // TEST-NET-1 192.0.2.0/24
        || (first == 198 && second == 51 && third == 100) // TEST-NET-2 198.51.100.0/24
        || (first == 203 && second == 0 && third == 113) // TEST-NET-3 203.0.113.0/24
        || (!allow_private_lan
            && (ip.is_private()
                || (first == 100 && second >> 6 == 1) // 100.64.0.0/10 CGNAT
                // 198.18.0.0/15 benchmarking: treated like private LAN space,
                // so blocked only when allow_private_lan is false. Operators
                // who explicitly allow private LAN (e.g. isolated netns
                // fixtures using 198.18.0.1 as a fake public address) retain it.
                || (first == 198 && second & 0xfe == 18)))
}

fn is_forbidden_v6(ip: Ipv6Addr, allow_private_lan: bool) -> bool {
    let s = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_unicast_link_local()
        || ip.is_multicast()
        // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48 embed an
        // IPv4 target; block the prefixes wholesale.
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
        // IPv4-translated ::ffff:0:0:0/96 (translated prefix; to_canonical
        // only folds the ::ffff:0:0/96 mapped form, not this one).
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
        // Deprecated IPv4-compatible ::/96 (also covers :: and ::1).
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || s[0] == 0x2002 // 2002::/16 6to4
        || (s[0] == 0x2001 && s[1] == 0) // 2001::/32 Teredo
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 discard-only
        || (s[0] == 0x2001 && s[1] & 0xfff0 == 0x0010) // 2001:10::/28 ORCHID
        || (s[0] == 0x2001 && s[1] & 0xfff0 == 0x0020) // 2001:20::/28 ORCHIDv2
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0) // 2001:2::/48 benchmarking
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0) // 3fff::/20 documentation
        || (!allow_private_lan && ip.is_unique_local())
}

fn check_port(port: u16, block_port_25: bool) -> Result<(), DnsError> {
    if port == 0 {
        return Err(DnsError::ZeroDestinationPort);
    }
    if block_port_25 && port == 25 {
        return Err(DnsError::Port25Blocked);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ip_only_forwarding_does_not_require_or_relax_dns_configuration() {
        let dns = DnsResolver::deferred_system();
        let missing = NetError::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        *dns.config_error.lock().await = Some((Instant::now(), missing));
        let allowed = dns
            .resolve_and_validate("198.18.0.1", 8443, DnsPolicy::System, true, true)
            .await
            .unwrap();
        assert_eq!(
            allowed,
            vec!["198.18.0.1:8443".parse::<SocketAddr>().unwrap()]
        );
        for (target, port) in [
            ("198.18.0.1", 25),
            ("127.0.0.1", 443),
            ("169.254.169.254", 443),
        ] {
            assert!(
                dns.resolve_and_validate(target, port, DnsPolicy::System, true, true)
                    .await
                    .is_err()
            );
        }
        assert!(matches!(
            dns.resolve_and_validate("test.invalid", 443, DnsPolicy::System, true, true)
                .await,
            Err(DnsError::ResolverConfig(_))
        ));
        assert!(dns.resolver.get().is_none());
    }

    #[tokio::test]
    async fn recovered_host_dns_is_loaded_once_for_concurrent_users() {
        let dns = DnsResolver::deferred_system();
        let missing = NetError::from(std::io::Error::from(std::io::ErrorKind::NotFound));
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(6))
            .expect("clock supports the retry window");
        *dns.config_error.lock().await = Some((expired, missing));
        let (left, right) = tokio::join!(dns.configured(), dns.configured());
        assert!(std::ptr::eq(left.unwrap(), right.unwrap()));
        assert!(dns.config_error.lock().await.is_none());
    }
}
