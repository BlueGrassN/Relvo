//! Translate one authorized rule into its per-listener publications.
use super::{Active, RuleManager, invalid, route};
use crate::dispatcher::{ListenerKey, Plan};
use crate::guard::validate_resolved_endpoint;
use crate::port_range::expand_rule_ports;
use crate::udp::{UdpProxyConfig, UdpRouteConfig};
use relvo_proto::v1::{CutoffMode, Protocol, RuleSpec};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use uuid::Uuid;

impl RuleManager {
    fn validate_plan(&self, rule: &super::Rule) -> io::Result<()> {
        // Tunnel UDP is supported (dispatcher dials `UdpStream` legs), so
        // hops no longer make UDP unsupported. The ForceTerminate cutoff
        // still rejects UDP: UDP associations cannot be force-killed.
        let udp_unsupported = rule.cutoff == CutoffMode::ForceTerminate;
        if rule.protocol == Protocol::Unspecified
            || rule.cutoff == CutoffMode::Unspecified
            || rule.target.host.trim().is_empty()
            || (rule.protocol != Protocol::Tcp && udp_unsupported)
        {
            return Err(invalid("unsupported route or cutoff"));
        }
        if let Some(pool) = &rule.tcp.direct_targets {
            if self.selector_factory.is_none()
                || rule.protocol != Protocol::Tcp
                || !rule.hops.is_empty()
                || rule.ports.start() != rule.ports.end()
            {
                return Err(invalid(
                    "direct candidates require a selector and one direct TCP port",
                ));
            }
            pool.validate(
                &rule.target,
                SocketAddr::new(rule.listen_ip.to_canonical(), *rule.ports.start()),
                rule.tcp.direct_options.bind_ip,
            )?;
        }
        Ok(())
    }

    fn mux_enabled(&self, rule: &super::Rule, hops: &[crate::ResolvedHop]) -> io::Result<bool> {
        let signed = self.signed_udp_mux.contains(&rule.tcp.rule_id);
        let mux = signed || self.udp_mux_rules.contains(&rule.tcp.rule_id);
        if mux {
            use relvo_transport::proxy_proto::ProxyProtoMode;
            if rule.protocol != Protocol::Udp
                || (!signed && self.selector_factory.is_some())
                || self.route_matcher.is_some()
                || !(1..=3).contains(&hops.len())
                || hops.iter().any(|hop| {
                    hop.node_id.is_nil()
                        || hop.grant.is_some()
                        || !matches!(
                            hop.scheme.as_str(),
                            "tls" | "wss" | crate::tunnel_server::RETURN_TLS
                        )
                })
                || rule.udp_proxy.send_v2
                || rule.udp_proxy.trusted_proxies.is_some()
                || rule.tcp.proxy_mode != ProxyProtoMode::Off
                || rule.tcp.outbound_proxy_mode != ProxyProtoMode::Off
            {
                return Err(invalid(
                    "udp_mux requires a static UDP route with 1–3 authenticated TLS/WSS hops, no grants or Proxy Protocol",
                ));
            }
        }
        Ok(mux)
    }

    pub(super) fn plan(
        &self,
        active: &mut Active,
        plans: &mut Vec<(ListenerKey, Uuid, Plan)>,
    ) -> io::Result<()> {
        let rule = &active.rule;
        let hops = rule.route(&self.rt, &active.path)?;
        self.validate_plan(rule)?;
        let mux = self.mux_enabled(rule, hops)?;
        let ports = RuleSpec {
            listen_port_start: u32::from(*rule.ports.start()),
            listen_port_end: u32::from(*rule.ports.end()),
            port_map_mode: rule.mapping.into(),
            ..Default::default()
        };
        for (listen, port) in expand_rule_ports(&ports, rule.target.port.into(), 256)? {
            route::validate(hops, &rule.target.host, port)?;
            let addr = SocketAddr::new(rule.listen_ip.to_canonical(), listen);
            let source = rule.tcp.direct_options.bind_ip;
            let host_ip: Option<IpAddr> = rule.target.host.parse().ok();
            let direct = if hops.is_empty() {
                // IP literals are validated (SSRF, self-route, source
                // family) and pinned here because UDP routes are
                // SocketAddr-based. Hostnames stay unpinned for TCP:
                // dial_direct resolves and validates candidates on every
                // connection, so a direct TCP target keeps its name for
                // per-connection resolution and candidate failover.
                if let Some(ip) = host_ip {
                    let resolved = SocketAddr::new(ip, port);
                    let target =
                        validate_resolved_endpoint(resolved, rule.target.allow_private_lan)
                            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                    if target == addr
                        || source.is_some_and(|ip| ip.is_ipv4() != target.ip().is_ipv4())
                    {
                        return Err(invalid("self route or mismatched source family"));
                    }
                    Some(target)
                } else {
                    None
                }
            } else {
                None
            };
            for proto in [Protocol::Tcp, Protocol::Udp] {
                if rule.protocol != Protocol::TcpUdp && rule.protocol != proto {
                    continue;
                }
                let key = (addr, proto);
                let plan = if proto == Protocol::Tcp {
                    let mut target = rule.target.clone();
                    target.port = port;
                    if let Some(addr) = direct {
                        target.host = addr.ip().to_string();
                    }
                    Plan::Tcp(Arc::new(active.handler(
                        &self.rt,
                        hops,
                        target,
                        self.route_matcher.clone(),
                        self.selector_factory.as_ref(),
                    )))
                } else if hops.is_empty() {
                    Plan::Udp(
                        UdpRouteConfig {
                            target: direct.ok_or_else(|| {
                                // Dynamic DNS resolution is TCP-only
                                // (per-connection re-resolution in
                                // `dial_direct`); direct UDP targets must
                                // be IP literals validated at plan time,
                                // so hostnames fail closed here. Tunnel
                                // UDP does not take this branch.
                                invalid("UDP direct target host must be an IP literal")
                            })?,
                            guard: rule.guard.clone(),
                            version: 0,
                            allow_private_lan: rule.target.allow_private_lan,
                            egress_bind_ip: source,
                            peek: rule.tcp.peek.clone(),
                            rate_buckets: super::rates::udp_pair(active),
                            metrics: Some(active.metrics.clone()),
                            idle_override: rule.udp_idle_override,
                            proxy: UdpProxyConfig {
                                trusted_proxies: rule.udp_proxy.trusted_proxies.clone(),
                                send_v2: rule.udp_proxy.send_v2,
                            },
                        },
                        active.log.clone(),
                    )
                } else {
                    // Tunnel UDP: the dispatcher admits each association
                    // through the handler, which dials a `UdpStream` leg.
                    // The target host stays unresolved at ingress
                    // (charter SSRF invariant); the egress node resolves
                    // and validates it under its own policy. `route::validate`
                    // above already bounded the authority length.
                    let mut target = rule.target.clone();
                    target.port = port;
                    let handler = active.handler(
                        &self.rt,
                        hops,
                        target,
                        self.route_matcher.clone(),
                        // An authenticated UDP command is pinned to this exact
                        // signed path. A selector for a separate service
                        // cannot replace its target or add a grant.
                        if mux {
                            None
                        } else {
                            self.selector_factory.as_ref()
                        },
                    );
                    if mux {
                        Plan::UdpMux(Arc::new(handler))
                    } else {
                        Plan::UdpTunnel(Arc::new(handler))
                    }
                };
                active.keys.push(key);
                plans.push((key, rule.tcp.rule_id, plan));
            }
        }
        Ok(())
    }
}
