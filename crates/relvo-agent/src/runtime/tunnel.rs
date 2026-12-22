//! Tunnel policy and server assembly for [`super::AgentRuntime`].

use std::io;
use std::sync::Arc;

use super::signed::SignedRoutes;
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::{TunnelListener, TunnelServerModule};
use relvo_transport::registry::TransportRegistry;

use super::{AgentRuntime, RuntimeError, SnapshotTunnelPolicy};
use crate::snapshot::Snapshot;

impl AgentRuntime {
    fn policy_for_snapshot(
        &self,
        generation: Option<&Snapshot>,
        preview: bool,
    ) -> Arc<SnapshotTunnelPolicy> {
        let routes = if preview && let Some(generation) = generation {
            Arc::new(SignedRoutes::new(&self.config, generation, &mut None))
        } else {
            self.tunnel_lifetime.routes.clone().unwrap_or_default()
        };
        let diagnostics = generation
            .filter(|_| {
                !preview
                    && !self
                        .config
                        .known_extensions
                        .contains(relvo_proto::SIGNED_PEER_CAPABILITY)
            })
            .map(|snapshot| {
                Arc::new(super::diagwire::transfer::Receiver {
                    state: self.diag_state.clone(),
                    probes: self.probes.clone(),
                    dial: self.diag_dialer(),
                    routes: routes.clone(),
                    local: self.config().node_id,
                    store: self.store.clone(),
                    epoch: snapshot.cluster_epoch.clone(),
                    version: snapshot.config_version,
                }) as Arc<dyn relvo_core::tunnel_server::TunnelPolicy>
            });
        Arc::new(SnapshotTunnelPolicy::new(routes, diagnostics))
    }

    fn build_policy_for(&self, generation: &Snapshot) -> Arc<SnapshotTunnelPolicy> {
        self.policy_for_snapshot(Some(generation), false)
    }

    fn build_policy_for_current(&self) -> Arc<SnapshotTunnelPolicy> {
        self.policy_for_snapshot(self.store.current().as_deref(), false)
    }

    fn build_server(
        &self,
        registry: TransportRegistry,
        dns: DnsResolver,
        policy: Arc<SnapshotTunnelPolicy>,
    ) -> TunnelServerModule {
        // Wire metering: every factory-minted/rotated/one-shot server
        // gets the runtime metrics resolver (same canonical arcs as
        // engine ingress + sampler), so tunnel wire bytes land in
        // `wire_rx`/`wire_tx`.
        // A relay can finish its upstream dial only after a replacement
        // has been published. Resolve this server's eligible IDs now so an
        // admitted flow does not attach to a later owner's counters.
        let mut sources = std::collections::HashMap::new();
        if let Some(view) = self.store.current() {
            for (id, rule) in &view.rules {
                if !rule.hops.is_empty() || rule.tunnel_assignment.is_some() {
                    let metrics = self.metrics_for(*id);
                    if rule
                        .pro_extensions
                        .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
                        || rule
                            .pro_extensions
                            .get(relvo_proto::stage::CAPABILITY)
                            .is_some_and(|v| relvo_proto::stage::Stage::directional(v))
                    {
                        metrics.enable_forwarded_directions();
                    }
                    sources.insert(*id, metrics);
                }
            }
            // The panel also supplies an egress policy for every direct
            // listener. That policy alone never grants tunnel admission.
            // SignedRoutes requires the corresponding tunnel rule above.
            // Direct listeners own their meters through the engine.
        }
        let diag = self.diag_state.clone();
        let metrics_registry = self.registry.clone();
        let metrics_for: crate::telemetry::MetricsResolver = Arc::new(move |id| {
            sources
                .get(&id)
                .cloned()
                .unwrap_or_else(|| metrics_registry.resolve(&diag, id))
        });
        let server = TunnelServerModule::new(
            registry,
            dns,
            policy as Arc<dyn relvo_core::tunnel_server::TunnelPolicy>,
            Some(self.pipes.clone()),
        )
        .with_idle_timeout(self.config.tunnel_idle_timeout)
        .with_admission(self.tunnel_lifetime.control.stamp())
        .with_semaphore(self.tunnel_lifetime.slots.clone())
        .with_metrics_for(Some(metrics_for));
        let server = if let Some(routes) = self.tunnel_lifetime.routes.as_ref() {
            server.with_reverse_paths(
                self.transports.reverse.clone(),
                routes.return_entries.clone(),
                routes.return_exits.clone(),
            )
        } else {
            server
        };
        if self.config.grant_factory.is_some() {
            let grants = self
                .tunnel_lifetime
                .routes
                .as_ref()
                .map(|s| s.grants.clone())
                .unwrap_or_default();
            server.with_grant_verifier(Some(grants))
        } else {
            server
        }
    }

    /// Build (but do not install) the tunnel policy for a generation.
    #[must_use]
    pub fn tunnel_policy_for(&self, generation: &Snapshot) -> Arc<SnapshotTunnelPolicy> {
        let committed = self.tunnel_lifetime.routes.is_some()
            && self
                .store
                .current()
                .as_deref()
                .is_some_and(|s| std::ptr::eq(generation, s));
        self.policy_for_snapshot(Some(generation), !committed)
    }

    /// Current installed tunnel policy clone. `None` when no server is
    /// installed or the installed generation went stale (never presents
    /// a superseded generation as current; see `tunnel_stale`).
    #[must_use]
    pub fn tunnel_policy(&self) -> Option<Arc<SnapshotTunnelPolicy>> {
        self.tunnel_policy.clone()
    }

    #[must_use]
    pub fn tunnel_server(&self) -> Option<&TunnelServerModule> {
        self.tunnel_server.as_ref()
    }

    /// True when an installed tunnel server was superseded by a changed
    /// generation but could not be rebuilt (no factory pair available):
    /// it has been uninstalled and the supervisor must reinstall.
    #[must_use]
    pub fn tunnel_stale(&self) -> bool {
        self.tunnel_stale.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Install a tunnel server from a retained factory: the factory is
    /// called once now and again on every changed generation to rebuild
    /// server+policy (rotation). Returns the installed policy, or
    /// `None` when the factory cannot produce an initial pair.
    pub fn install_tunnel_server_with_factory(
        &mut self,
        factory: super::TunnelFactory,
    ) -> Option<Arc<SnapshotTunnelPolicy>> {
        let (registry, dns) = factory()?;
        let policy = self.build_policy_for_current();
        let server = self.build_server(registry, dns, policy.clone());
        self.tunnel_server = Some(server);
        self.tunnel_policy = Some(policy.clone());
        self.tunnel_factory = Some(factory);
        self.tunnel_stale
            .store(false, std::sync::atomic::Ordering::Relaxed);
        Some(policy)
    }

    /// Install a tunnel server from a caller-owned registry and DNS resolver.
    /// This pair supports only the initial installation. The next generation
    /// change marks the tunnel server stale. Use
    /// `install_tunnel_server_with_factory` for automatic rotation.
    /// Returns the active policy generation. Already accepted connections
    /// keep their previous `TunnelServerModule` clone alive.
    pub fn install_tunnel_server(
        &mut self,
        registry: TransportRegistry,
        dns: DnsResolver,
    ) -> Arc<SnapshotTunnelPolicy> {
        let cell = Arc::new(std::sync::Mutex::new(Some((registry, dns))));
        let factory: super::TunnelFactory = Arc::new(move || {
            cell.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        });
        self.install_tunnel_server_with_factory(factory)
            .unwrap_or_else(|| self.build_policy_for_current())
    }

    /// Rotation on changed generations (called from reconcile): rebuild
    /// from the retained factory, or uninstall + mark stale when no
    /// pair is available. Returns `(rotated, stale)`.
    pub(super) fn rotate_tunnel(&mut self, generation: &Snapshot) -> (bool, bool) {
        let installed = self.tunnel_server.is_some()
            || self.tunnel_policy.is_some()
            || self.tunnel_factory.is_some();
        if !installed {
            return (
                false,
                self.tunnel_stale.load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        let rebuilt = self.tunnel_factory.as_ref().and_then(|factory| factory());
        if let Some((registry, dns)) = rebuilt {
            let policy = self.build_policy_for(generation);
            let server = self.build_server(registry, dns, policy.clone());
            self.tunnel_server = Some(server);
            self.tunnel_policy = Some(policy);
            self.tunnel_stale
                .store(false, std::sync::atomic::Ordering::Relaxed);
            (true, false)
        } else {
            tracing::warn!(
                "tunnel server superseded by new generation with no factory pair to rebuild; \
                 uninstalled server and marked stale — supervisor must reinstall"
            );
            self.tunnel_server = None;
            self.tunnel_policy = None;
            self.tunnel_factory = None;
            self.tunnel_stale
                .store(true, std::sync::atomic::Ordering::Relaxed);
            (false, true)
        }
    }

    /// Bind the configured tunnel listeners on the installed server. The
    /// caller (the supervisor or diagnostic `accept_registered`) owns the
    /// accept loops and spawns a handler with a module clone for each
    /// connection. Generation changes affect only new connections.
    pub async fn listen_tunnel(&self) -> Result<Vec<TunnelListener>, RuntimeError> {
        if self.tunnel_server.is_none() {
            return Err(RuntimeError::TunnelNotInstalled);
        }
        let mut listeners = Vec::with_capacity(self.config.tunnel_listens.len());
        for cfg in &self.config.tunnel_listens {
            listeners.push(self.bind_tunnel(cfg).await?);
        }
        Ok(listeners)
    }

    pub(crate) async fn bind_tunnel(
        &self,
        cfg: &relvo_core::ListenerConfig,
    ) -> Result<TunnelListener, RuntimeError> {
        let server = self
            .tunnel_server()
            .ok_or(RuntimeError::TunnelNotInstalled)?;
        if cfg.scheme == "cdn_wss" && !self.config.enrolled_cdn {
            return Err(RuntimeError::Engine(io::Error::other(
                "CDN listener requires an enrolled transport",
            )));
        }
        if relvo_proto::is_extension_scheme(&cfg.scheme)
            && (!self.config.assigned_streams.contains(&cfg.scheme)
                || !server.is_assigned_stream(&cfg.scheme))
        {
            return Err(RuntimeError::Engine(io::Error::other(format!(
                "binding {} tunnel listener requires an authenticated factory",
                cfg.scheme
            ))));
        }
        let listener = server.listen(cfg).await.map_err(|error| {
            RuntimeError::Engine(io::Error::other(format!(
                "binding {} tunnel listener at {}: {error}",
                cfg.scheme, cfg.listen_addr,
            )))
        })?;
        Ok(listener)
    }

    /// A control request cannot register a listener. Resolve the unique
    /// logical endpoint from installed local receiver assignments only.
    /// One bound socket per scheme also supports an external NAT port.
    pub(crate) fn diagnostic_endpoint(&self, cfg: &relvo_core::ListenerConfig) -> Option<String> {
        use super::compile::Disposition;
        use relvo_proto::diag::native_scheme;
        if native_scheme(&cfg.scheme).is_none()
            || self
                .config
                .known_extensions
                .contains(relvo_proto::SIGNED_PEER_CAPABILITY)
        {
            return None;
        }
        let routes = self.tunnel_lifetime.routes.as_ref()?;
        let snapshot = self.current_snapshot()?;
        let count = self
            .config
            .tunnel_listens
            .iter()
            .filter(|l| l.scheme == cfg.scheme)
            .count();
        let suffix = format!(":{}", cfg.listen_addr.port());
        if count > 1
            && self
                .config
                .tunnel_listens
                .iter()
                .filter(|l| {
                    l.scheme == cfg.scheme && l.listen_addr.port() == cfg.listen_addr.port()
                })
                .count()
                != 1
        {
            return None;
        }
        let mut endpoints = snapshot.rules.iter().filter_map(|(id, rule)| {
            // Return assignments carry the remote ingress address. They
            // never describe a listener on this node, even on mixed exits.
            if !relvo_proto::requires_route_stage(rule)
                || !matches!(routes.disposition(*id), Disposition::Receiver)
            {
                return None;
            }
            let hop = rule.hops.first()?;
            (native_scheme(&hop.scheme) == Some(cfg.scheme.as_str())
                && !hop.endpoint.is_empty()
                && (count == 1 || hop.endpoint.split('/').next()?.ends_with(&suffix)))
            .then_some(&hop.endpoint)
        });
        let endpoint = endpoints.next()?;
        endpoints
            .all(|other| other == endpoint)
            .then(|| endpoint.clone())
    }
}
