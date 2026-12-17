use std::io::{self, Write};
use std::time::Duration;
use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc};

use anyhow::{Context, Result, anyhow, bail, ensure};
use relvo_cli::memory::MemoryProfile;
use relvo_core::dns::{DnsResolver, valid_target_host};
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::{GuardConfig as CoreGuardConfig, GuardModule, SourceIpPolicy};
use relvo_core::peek::PeekPolicy;
use relvo_core::{TargetEndpoint, sockopt::SocketOptions, tcp::TcpConfig};
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;

use crate::config::{self, RuleConfig};

/// Upper bound on draining listeners and tracked sessions during shutdown.
/// On expiry the process exits anyway rather than hanging forever.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

fn parse_rule_protocol(s: &str) -> Result<Protocol> {
    Ok(match s {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "tcp_udp" => Protocol::TcpUdp,
        _ => bail!("unsupported rule protocol"),
    })
}

impl RuleConfig {
    fn validate_rate(&self) -> Result<()> {
        ensure!(
            self.rate_burst_bytes == 0
                || self.rate_up_bytes_per_sec != 0
                || self.rate_down_bytes_per_sec != 0,
            "rate_burst_bytes requires rate_up_bytes_per_sec or rate_down_bytes_per_sec"
        );
        Ok(())
    }

    async fn compile(self, rt: &mut Runtime, direct_options: SocketOptions) -> Result<Rule> {
        self.validate_rate()?;
        let start = self.listen.port();
        let end = self.listen_port_end.unwrap_or(start);
        let scoped = matches!(self.listen, SocketAddr::V6(a) if a.scope_id() != 0);
        ensure!(!scoped, "scoped IPv6 listeners are unsupported");
        let mapping = PortMapMode::from(self.port_map_mode);
        let protocol = parse_rule_protocol(self.protocol.as_str())?;
        let port = self.target_port.get();
        let target_ports = match mapping {
            PortMapMode::Range1To1 => port..=port.saturating_add(end.saturating_sub(start)),
            _ => port..=port,
        };
        ensure!(!target_ports.contains(&25), "outbound port 25 is blocked");
        let host = self.target_host;
        ensure!(valid_target_host(&host), "invalid target_host");
        ensure!(
            !self.udp_mux
                || (protocol == Protocol::Udp && !self.hops.is_empty() && !self.udp_proxy),
            "udp_mux requires a UDP tunnel without Proxy Protocol"
        );
        if self.hops.is_empty() {
            // Compile-time SSRF validation only: the resolved candidates are
            // discarded and the hostname is preserved as the target host.
            // Core `dial_direct` (`crates/relvo-core/src/tcp.rs`) re-resolves
            // per connection via `resolve_and_validate` and fails over across
            // candidates, so a hostname whose addresses are all blocked fails
            // here at compile time exactly as before, while a dynamic-DNS
            // host is picked up on later connections instead of being pinned
            // to the first address seen at startup.
            rt.dns
                .resolve_and_validate(&host, port, DnsPolicy::System, self.allow_private_lan, true)
                .await
                .map_err(|e| anyhow!("{e}"))?;
        }
        let mut path = Vec::new();
        for (index, hop) in (0..).zip(self.hops) {
            path.push(config::resolve_hop(index, hop)?);
        }
        let hops = path.iter().map(|h| h.node_id).collect();
        let previous = rt.routes.insert(self.id, path);
        ensure!(previous.is_none(), "duplicate rule id");
        // Resolve every operator rate/proxy field explicitly; nothing is
        // left to a `..Default::default()` spread that could swallow it.
        let trusted_proxies = config::parse_trusted_proxies(&self.trusted_proxies)?;
        let proxy_mode = relvo_transport::proxy_proto::ProxyProtoMode::from(self.proxy_mode);
        ensure!(
            proxy_mode == relvo_transport::proxy_proto::ProxyProtoMode::Off
                || !trusted_proxies.is_empty(),
            "proxy_mode requires at least one trusted_proxies entry"
        );
        let carries_udp = matches!(protocol, Protocol::Udp | Protocol::TcpUdp);
        let udp_proxy =
            config::udp_proxy_config(carries_udp, self.udp_proxy, trusted_proxies.clone());
        Ok(Rule {
            version: 1,
            listen_ip: self.listen.ip(),
            ports: start..=end,
            mapping,
            protocol,
            cutoff: CutoffMode::KeepExisting,
            hops,
            target: TargetEndpoint {
                host,
                port,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: self.allow_private_lan,
            },
            guard: Arc::new(GuardModule::with_config(
                SourceIpPolicy::default(),
                CoreGuardConfig {
                    max_concurrent: self.guard.max_concurrent,
                    max_concurrent_per_ip: self.guard.max_concurrent_per_ip,
                },
            )),
            tcp: TcpConfig {
                rule_id: self.id,
                proxy_mode,
                outbound_proxy_mode: relvo_transport::proxy_proto::ProxyProtoMode::Off,
                trusted_proxies,
                direct_options,
                direct_targets: None,
                peek: PeekPolicy {
                    block_bt: self.peek.block_bt,
                    block_plain_http: self.peek.block_plain_http,
                    allow_http_websocket: self.peek.allow_http_websocket,
                    require_tls: self.peek.require_tls,
                    reject_empty_sni: self.peek.reject_empty_sni,
                },
                peek_for_sni: self.peek.peek_for_sni,
                sni_policy: None,
                peek_first_chunk_timeout: Duration::ZERO,
                idle_timeout: self
                    .idle_timeout_secs
                    .map(|secs| Duration::from_secs(secs.get())),
                rate_up_bytes_per_sec: self.rate_up_bytes_per_sec,
                rate_down_bytes_per_sec: self.rate_down_bytes_per_sec,
                rate_burst_bytes: self.rate_burst_bytes,
                rate_buckets: None,
                metrics: None,
            },
            udp_proxy: udp_proxy?,
            udp_idle_override: None,
        })
    }
}

pub async fn run(file: &Path, profile: MemoryProfile) -> Result<()> {
    let config = config::load(file, profile)?;
    let budget = profile.budget();
    let base = file.parent().context("missing configuration directory")?;
    // Keep the field-level, redacted trust diagnostic: flattening it into a
    // generic message would discard exactly the context an operator needs.
    let registry = config.trust.build(base, config.local_node)?;
    let udp_workers = config::effective_udp_workers(config.udp_workers, budget.udp_workers)?;
    let mut rt = Runtime {
        local_node: config.local_node,
        routes: HashMap::new(),
        transports: Arc::new(registry),
        dns: Arc::new(DnsResolver::new()?),
        pipes: Arc::new(PipePool::new(budget.pipe_pairs, budget.pipe_bytes)),
        udp_workers,
        udp_capacity: 1024_usize.try_into()?,
        udp_idle_secs: 60_u64.try_into()?,
    };
    let options = SocketOptions {
        recv_buffer_size: budget.socket_buffer_bytes,
        send_buffer_size: budget.socket_buffer_bytes,
        ..SocketOptions::default()
    };
    let mut rules = Vec::new();
    let mut mux = Vec::new();
    for row in config.rules {
        let rule: RuleConfig = config::decode(row)?;
        if rule.udp_mux {
            mux.push(rule.id);
        }
        rules.push(Arc::new(rule.compile(&mut rt, options).await?));
    }
    #[cfg(unix)]
    let stopping = {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        async move {
            tokio::select! { _ = interrupt.recv() => (), _ = terminate.recv() => () }
        }
    };
    #[cfg(windows)]
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    #[cfg(windows)]
    let stopping = interrupt.recv();
    let mut manager = RuleManager::new_with_socket_buffer(rt, budget.socket_buffer_bytes)
        .with_udp_mux_rules(mux)
        .with_automatic_udp_queues(config.udp_workers.is_none());
    let result = async {
        manager.apply(&rules).await?;
        for rule in &rules {
            let version = manager.version(rule.tcp.rule_id);
            ensure!(version == Some(rule.version), "listener startup failed");
        }
        match writeln!(io::stderr().lock(), "ready") {
            Ok(()) => {}
            // A closed stderr pipe must not kill an otherwise healthy
            // service; record the loss and keep serving.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                tracing::warn!(
                    kind = ?error.kind(),
                    "readiness announcement lost because stderr is closed; continuing"
                );
            }
            Err(error) => return Err(error.into()),
        }
        stopping.await;
        Ok(())
    }
    .await;
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, manager.shutdown())
        .await
        .is_err()
    {
        tracing::error!(
            timeout_secs = SHUTDOWN_TIMEOUT.as_secs(),
            "manager shutdown timed out; exiting without a clean drain"
        );
    }
    result
}
