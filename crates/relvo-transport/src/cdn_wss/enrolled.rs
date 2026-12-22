//! A public CDN connection authenticates an origin domain. Route assignment
//! additionally requires the authenticated private node on the far side.
use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderValue, header::HOST};
use relvo_crypto::{
    ca::NodeCertificate,
    cdn_token,
    ed25519::{SigningKey, VerifyingKey},
};
use rustls::RootCertStore;
use tokio::net::TcpStream;
use uuid::Uuid;

use super::{CdnWssTransportModule, Listener, auth_error, verify_request};
use crate::{
    BoxedSessionAcceptor, ListenerConfig, TransportError, TransportFactory, TunnelEndpoint,
    TunnelSession,
    raw::{self, AcceptedTransport, SessionStream, check_scheme, deadline, invalid, session},
    tls::{ServerTls, TlsTransportModule, parse_pin},
    wss::upgrade_server_with_peer,
};

#[derive(Clone)]
pub struct EnrolledCdnWss {
    outer: CdnWssTransportModule,
    inner: TlsTransportModule,
    leaf: Arc<dyn Fn() -> Arc<NodeCertificate> + Send + Sync>,
    authority: Option<String>,
}

impl EnrolledCdnWss {
    pub fn new(
        roots: RootCertStore,
        inner: TlsTransportModule,
        node: Uuid,
        signer: SigningKey,
        leaf: impl Fn() -> Arc<NodeCertificate> + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        if node.is_nil() {
            return Err(invalid("missing CDN node identity"));
        }
        Ok(Self {
            outer: CdnWssTransportModule::new(roots)?
                .with_client_identity(*node.as_bytes(), signer),
            inner,
            leaf: Arc::new(leaf),
            authority: None,
        })
    }

    pub fn with_origin(
        mut self,
        authority: &str,
        path: &str,
        chain: &str,
        key: &str,
    ) -> Result<Self, TransportError> {
        authority
            .parse::<http::uri::Authority>()
            .map_err(|_| invalid("invalid CDN authority"))?;
        if authority.contains('@') || path.contains('|') {
            return Err(invalid("invalid CDN authority or path"));
        }
        self.authority = Some(cdn_token::normalize_authority(authority));
        // The standalone authorizer stays closed. Only the enrolled
        // acceptor below is able to use the operator's origin identity.
        self.outer = self.outer.with_listener_pem(chain, key, path, |_| None)?;
        Ok(self)
    }

    pub(crate) fn origin(&self) -> Option<(&str, &http::uri::PathAndQuery)> {
        Some((
            self.authority.as_deref()?,
            &self.outer.listener.as_ref()?.path,
        ))
    }

    pub(crate) async fn connect_peer(
        &self,
        target: &TunnelEndpoint,
        expected: Uuid,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        if expected.is_nil() || target.auth_credential.is_some() {
            return Err(auth_error(
                "missing assigned CDN peer or invalid credential",
            ));
        }
        parse_pin(target)?;
        let leaf = (self.leaf)();
        let encoded = cdn_token::certificate_header(leaf.certificate_der().as_ref())
            .map_err(|_| auth_error("invalid node leaf"))?;
        let mut header =
            HeaderValue::from_str(&encoded).map_err(|_| invalid("invalid node leaf"))?;
        header.set_sensitive(true);
        // The signed pin refers to the enrolled agent, never the public edge.
        let mut edge = target.clone();
        edge.pinned_spki_sha256 = None;
        deadline(async {
            let (peer, outer) = self.outer.connect_outer(&edge, Some(header)).await?;
            let SessionStream::WebSocket(ws, _) = outer else {
                return Err(invalid("missing CDN WebSocket"));
            };
            let stream = self.inner.dial_cdn(ws, target, expected).await?;
            Ok(session(peer, stream))
        })
        .await
    }
}

#[async_trait]
impl TransportFactory for EnrolledCdnWss {
    fn scheme(&self) -> &'static str {
        "cdn_wss"
    }

    async fn connect(
        &self,
        _target: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        Err(auth_error("enrolled CDN requires an assigned node"))
    }

    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        check_scheme(self.scheme(), &cfg.scheme)?;
        let listener = self
            .outer
            .listener
            .clone()
            .ok_or_else(|| invalid("missing CDN origin"))?;
        raw::listen(
            cfg.listen_addr,
            Acceptor {
                tls: ServerTls::new(listener.tls.clone(), cfg)?,
                listener,
                module: self.clone(),
            },
        )
        .await
    }
}

struct Acceptor {
    tls: ServerTls,
    listener: Arc<Listener>,
    module: EnrolledCdnWss,
}

impl Acceptor {
    fn authorize(&self, request: &http::Request<()>) -> Option<(Uuid, VerifyingKey)> {
        let headers = request.headers();
        let mut hosts = headers.get_all(HOST).iter();
        let host = cdn_token::normalize_authority(hosts.next()?.to_str().ok()?);
        let mut leaves = headers.get_all(cdn_token::CERTIFICATE_HEADER).iter();
        let cert = leaves.next()?;
        if hosts.next().is_some()
            || leaves.next().is_some()
            || self.module.authority.as_deref()? != host
        {
            return None;
        }
        let (der, key) = cdn_token::parse_certificate_header(cert.as_bytes()).ok()?;
        let node = verify_request(
            request,
            &self.listener.path,
            &self.module.outer.nonces,
            |node| {
                self.module
                    .inner
                    .verify_upgrade_leaf(&der, node, &key)
                    .ok()?;
                Some(key)
            },
        )?;
        Some((node, key))
    }
}

#[async_trait]
impl AcceptedTransport for Acceptor {
    async fn establish(&self, tcp: TcpStream) -> Result<SessionStream, TransportError> {
        let mut verified = None;
        let upgraded = upgrade_server_with_peer(
            self.tls.handshake(tcp).await?,
            &self.listener.path,
            |request| {
                let (node, key) = self.authorize(request)?;
                verified = Some(key);
                Some(Some(node))
            },
        )
        .await?;
        let (SessionStream::WebSocket(ws, Some(node)), Some(key)) = (upgraded, verified) else {
            return Err(auth_error("missing CDN authentication"));
        };
        self.module.inner.accept_cdn(ws, node, &key).await
    }
}
