use std::collections::HashMap;
use std::sync::Arc;

use uuid::Uuid;

mod websockets;
pub use websockets::WebSocketListeners;

use crate::raw::RawTransportModule;
use crate::tls::TlsTransportModule;
use crate::wss::WssTransportModule;
use crate::{
    BoxedSessionAcceptor, ListenerConfig, TransportError, TransportFactory, TunnelEndpoint,
    TunnelSession,
};

/// Parse built-in endpoint addresses and optional TLS identity overrides without dialing.
/// Factory availability and credentials are checked separately by the configured transport.
pub fn validate_builtin_address(target: &TunnelEndpoint) -> Result<(), TransportError> {
    let scheme = target.scheme.as_str();
    if !matches!(scheme, "raw" | "tls" | "wss" | "cdn_wss") {
        return Err(TransportError::UnsupportedScheme(scheme.to_owned()));
    }
    let logical = crate::raw::LogicalEndpoint::parse(target, scheme)?;
    // The WebSocket Upgrade formats the parsed path (including an implicit slash)
    // back into a URI, which can exceed the URI limit even when the input fits.
    if let Some(path) = &logical.path {
        if scheme == "cdn_wss" && path.as_str().contains('|') {
            return Err(crate::raw::invalid("invalid CDN path"));
        }
        format!("wss://{}{path}", logical.authority)
            .parse::<http::Uri>()
            .map_err(|_| crate::raw::invalid("malformed WebSocket request endpoint"))?;
    }
    if let Some(via) = &target.via_endpoint {
        crate::raw::parse_via(via)?;
    }
    if scheme == "raw" {
        if target.server_name.is_some() || target.pinned_spki_sha256.is_some() {
            return Err(crate::raw::invalid(
                "raw transport cannot authenticate a peer",
            ));
        }
    } else {
        crate::tls::server_name(target, &logical)?;
        crate::tls::parse_pin(target)?;
    }
    Ok(())
}

/// Check a certificate-only extension endpoint before any network operation.
/// Use the same authority parser as the native transports. A scheme, URI
/// path, userinfo or alternative dial address cannot select another peer.
pub fn validate_assigned_address(
    target: &TunnelEndpoint,
    expected: Uuid,
) -> Result<(), TransportError> {
    crate::raw::parse_via(&target.endpoint)?;
    if target.endpoint.contains('%') {
        return Err(crate::raw::invalid("scoped addresses are not supported"));
    }
    crate::tls::AssignedPeer::for_endpoint(target)?.bind(expected)?;
    let assigned = relvo_crypto::ca::node_dns_name(*expected.as_bytes());
    if target.server_name.as_deref() != Some(&assigned) {
        return Err(TransportError::Auth(
            "expected assigned node server name".into(),
        ));
    }
    Ok(())
}

/// Runtime registry mapping scheme names to concrete transport factories.
/// Callers can also register extension factories using the frozen trait.
#[derive(Default, Clone)]
pub struct TransportRegistry {
    pub reverse: crate::reverse::ReversePool,
    factories: HashMap<String, Registration>,
}

#[derive(Clone)]
struct Registration {
    factory: Arc<dyn TransportFactory>,
    private: Option<PrivateFactory>,
}

#[derive(Clone)]
enum PrivateFactory {
    Tls(Arc<TlsTransportModule>),
    Wss(Arc<WssTransportModule>),
    Cdn(Arc<crate::cdn_wss::EnrolledCdnWss>),
    AssignedStream,
}
impl TransportRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the built-in transports using their configured trust and listener policies.
    #[must_use]
    pub fn with_builtins(
        tls: crate::tls::TlsTransportModule,
        wss: crate::wss::WssTransportModule,
        cdn_wss: crate::cdn_wss::CdnWssTransportModule,
    ) -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(RawTransportModule));
        registry.register_private(tls, wss);
        registry.register(Arc::new(cdn_wss));
        registry
    }

    pub fn register(&mut self, factory: Arc<dyn TransportFactory>) {
        // A plain registration must never silently downgrade or replace a
        // private (node-authenticating) registration for the same scheme:
        // the original registration (factory and private binding) is kept.
        // Use `register_private` to replace a private registration.
        let scheme = factory.scheme();
        if self
            .factories
            .get(scheme)
            .is_some_and(|entry| entry.private.is_some())
        {
            return;
        }
        self.insert(factory, None);
    }

    /// Register private TLS and WSS for node assignment checks on hop connections.
    pub fn register_private(&mut self, tls: TlsTransportModule, wss: WssTransportModule) {
        let tls = Arc::new(tls);
        let wss = Arc::new(wss);
        self.insert(tls.clone(), Some(PrivateFactory::Tls(tls)));
        self.insert(wss.clone(), Some(PrivateFactory::Wss(wss)));
    }

    /// Change only the operator-owned WebSocket listener path. Reuse the
    /// same enrolled TLS identity, verifier and optional outer layer.
    pub fn set_wss_path(&mut self, path: &str) -> Result<(), TransportError> {
        let Some(PrivateFactory::Tls(tls)) = &self.require("tls")?.private else {
            return Err(TransportError::Auth(
                "missing private TLS registration".into(),
            ));
        };
        let wss = Arc::new(WssTransportModule::new(tls.as_ref().clone(), path)?);
        self.insert(wss.clone(), Some(PrivateFactory::Wss(wss)));
        Ok(())
    }

    /// Only the end-to-end authenticated transport can satisfy an assigned
    /// hop. A standalone WebSocket or CDN certificate is insufficient.
    pub fn register_enrolled_cdn(&mut self, cdn: crate::cdn_wss::EnrolledCdnWss) {
        let cdn = Arc::new(cdn);
        self.insert(cdn.clone(), Some(PrivateFactory::Cdn(cdn)));
    }

    #[must_use]
    pub fn has_enrolled_cdn(&self) -> bool {
        self.factories
            .get("cdn_wss")
            .is_some_and(|entry| matches!(entry.private, Some(PrivateFactory::Cdn(_))))
    }

    /// A plain CDN session cannot carry an assigned route. TLS and WSS
    /// independently require their private registration in `connect_hop`.
    #[must_use]
    pub fn supports_native_route(&self, scheme: &str) -> bool {
        matches!(scheme, "tls" | "wss") || (scheme == "cdn_wss" && self.has_enrolled_cdn())
    }

    /// Explicit trust boundary for a non-native factory. The assembler must
    /// configure mutual certificate verification (including pins and live
    /// revocation checks) on both ends, return the authenticated node before
    /// stream open and permit at most one logical byte stream per session.
    /// A plain registration never conveys this authority.
    pub fn register_assigned_stream(
        &mut self,
        factory: Arc<dyn TransportFactory>,
    ) -> Result<(), TransportError> {
        if matches!(factory.scheme(), "" | "tls" | "wss" | "raw" | "cdn_wss") {
            return Err(TransportError::UnsupportedScheme(factory.scheme().into()));
        }
        self.insert(factory, Some(PrivateFactory::AssignedStream));
        Ok(())
    }

    #[must_use]
    pub fn is_assigned_stream(&self, scheme: &str) -> bool {
        self.factories
            .get(scheme)
            .is_some_and(|entry| matches!(entry.private, Some(PrivateFactory::AssignedStream)))
    }

    #[must_use]
    pub fn is_assigned_udp(&self, scheme: &str) -> bool {
        self.is_assigned_stream(scheme)
            && self
                .get(scheme)
                .is_some_and(|factory| factory.supports_udp_mux())
    }

    #[must_use]
    pub fn return_capacity(&self, scheme: &str) -> usize {
        if scheme == "tls"
            && self
                .factories
                .get(scheme)
                .is_some_and(|entry| matches!(entry.private, Some(PrivateFactory::Tls(_))))
        {
            return 2;
        }
        if !self.is_assigned_stream(scheme) {
            return 0;
        }
        self.get(scheme)
            .map_or(0, |factory| factory.return_capacity().min(8))
    }

    /// Replaces any existing registration for the factory's scheme,
    /// including a private binding (dropped without downgrade: the
    /// new plain registration cannot pass `connect_hop` node checks).
    /// Assembly code uses this to swap a bare built-in (e.g. a
    /// listener-less `cdn_wss`) for a fully configured module; silent
    /// no-op replacement via [`Self::register`] is never right there.
    pub fn register_or_replace(&mut self, factory: Arc<dyn TransportFactory>) {
        self.insert(factory, None);
    }

    /// Remove a transport from this registry and report whether it was registered.
    pub fn remove(&mut self, scheme: &str) -> bool {
        self.factories.remove(scheme).is_some()
    }

    /// Whether a factory is registered for `scheme`.
    #[must_use]
    pub fn contains(&self, scheme: &str) -> bool {
        self.factories.contains_key(scheme)
    }

    fn insert(&mut self, factory: Arc<dyn TransportFactory>, private: Option<PrivateFactory>) {
        self.factories.insert(
            factory.scheme().to_owned(),
            Registration { factory, private },
        );
    }

    #[must_use]
    pub fn get(&self, scheme: &str) -> Option<&Arc<dyn TransportFactory>> {
        self.factories.get(scheme).map(|entry| &entry.factory)
    }

    pub async fn connect(
        &self,
        target: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        let entry = self.require(&target.scheme)?;
        let session = entry.factory.connect(target).await?;
        if matches!(entry.private, Some(PrivateFactory::AssignedStream))
            && session.peer_node_id().is_none_or(|id| id.is_nil())
        {
            return Err(reject_peer(&session).await);
        }
        Ok(session)
    }

    /// Connect a hop, authenticating the assigned node. Only entries
    /// installed by the authenticated registration methods can verify
    /// `expected_node`. Every
    /// other registration (plain `tls`/`wss`, `raw`, `cdn_wss`, custom
    /// factories) fails closed with an authentication error instead of
    /// silently skipping the node-binding check.
    pub async fn connect_hop(
        &self,
        target: &TunnelEndpoint,
        expected_node: Uuid,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        let entry = self.require(&target.scheme)?;
        match &entry.private {
            Some(PrivateFactory::Tls(tls)) => {
                Box::pin(tls.connect_peer(target, Some(expected_node))).await
            }
            Some(PrivateFactory::Wss(wss)) => {
                Box::pin(wss.connect_peer(target, Some(expected_node))).await
            }
            Some(PrivateFactory::Cdn(cdn)) => {
                Box::pin(cdn.connect_peer(target, expected_node)).await
            }
            Some(PrivateFactory::AssignedStream) => {
                validate_assigned_address(target, expected_node)?;
                let session = entry.factory.connect(target).await?;
                if session.peer_node_id() != Some(expected_node) {
                    return Err(reject_peer(&session).await);
                }
                Ok(session)
            }
            None => Err(TransportError::Auth(format!(
                "expected_node authentication requires a private transport registered via register_private for scheme {}",
                target.scheme
            ))),
        }
    }

    pub async fn listen(
        &self,
        cfg: &ListenerConfig,
    ) -> Result<BoxedSessionAcceptor, TransportError> {
        self.require(&cfg.scheme)?.factory.listen(cfg).await
    }

    fn require(&self, scheme: &str) -> Result<&Registration, TransportError> {
        self.factories
            .get(scheme)
            .ok_or_else(|| TransportError::UnsupportedScheme(scheme.to_owned()))
    }
}

async fn reject_peer(session: &Arc<dyn TunnelSession>) -> TransportError {
    let message = "missing or mismatched assigned peer";
    match crate::raw::deadline(session.close()).await {
        Ok(()) => TransportError::Auth(message.into()),
        Err(error) => TransportError::Auth(format!("{message}; session close failed: {error}")),
    }
}
