use std::sync::Arc;

use async_trait::async_trait;
use http::header::HOST;
use http::{HeaderName, HeaderValue, uri::PathAndQuery};
use relvo_crypto::{
    cdn_token,
    ed25519::{NonceCache, SigningKey, VerifyingKey},
    pinning::verify_spki_pin,
};
use rustls::{
    ClientConfig, HandshakeKind, RootCertStore, ServerConfig,
    client::{Resumption, WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::CryptoProvider,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::raw::{
    self, AcceptedTransport, LogicalEndpoint, SessionStream, check_scheme, deadline, invalid,
    session,
};
use crate::tls::{ServerTls, parse_pin, peer_chain, reverify_server, server_name, tls_error};
use crate::wss::{client_request, parse_path, upgrade_client, upgrade_server_with_peer};
use crate::{
    BoxedSessionAcceptor, ListenerConfig, TransportError, TransportFactory, TunnelEndpoint,
    TunnelSession,
};

mod enrolled;
pub use enrolled::EnrolledCdnWss;

const TOKEN_LIMIT: usize = 512;
const NONCE_CAPACITY: usize = 16_384;
type NodeKeyLookup = dyn Fn([u8; 16]) -> Option<VerifyingKey> + Send + Sync;

/// CDN-compatible WebSocket with server-authenticated TLS and an independent
/// signed node token for each Upgrade.
#[derive(Clone)]
pub struct CdnWssTransportModule {
    client: Arc<ClientConfig>,
    verifier: Arc<dyn ServerCertVerifier>,
    signer: Option<Arc<ClientIdentity>>,
    listener: Option<Arc<Listener>>,
    nonces: Arc<NonceCache>,
}

struct ClientIdentity {
    node_id: [u8; 16],
    key: SigningKey,
}

struct Listener {
    tls: Arc<ServerConfig>,
    path: PathAndQuery,
    lookup_key: Box<NodeKeyLookup>,
}

impl CdnWssTransportModule {
    /// The caller supplies roots for this CDN trust boundary.
    pub fn new(roots: RootCertStore) -> Result<Self, TransportError> {
        let provider = ring_provider();
        let verifier: Arc<dyn ServerCertVerifier> =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(tls_error)?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier))
            .with_no_client_auth();
        config.resumption = Resumption::in_memory_sessions(256);
        config.enable_early_data = false;
        Ok(Self {
            client: Arc::new(config),
            verifier,
            signer: None,
            listener: None,
            nonces: Arc::new(NonceCache::new(NONCE_CAPACITY)),
        })
    }

    #[must_use]
    pub fn with_client_identity(mut self, node_id: [u8; 16], key: SigningKey) -> Self {
        self.signer = Some(Arc::new(ClientIdentity { node_id, key }));
        self
    }

    /// Installs the origin identity and a lookup for currently enrolled node keys.
    /// The module and its acceptors share the replay cache across reconfiguration.
    pub fn with_listener(
        mut self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        path: &str,
        lookup_key: impl Fn([u8; 16]) -> Option<VerifyingKey> + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        let path = parse_path(path)?;
        let mut config = ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(tls_error)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(tls_error)?;
        config.max_early_data_size = 0;
        self.listener = Some(Arc::new(Listener {
            tls: Arc::new(config),
            path,
            lookup_key: Box::new(lookup_key),
        }));
        Ok(self)
    }

    /// PEM-text convenience for [`Self::with_listener`]: parses the
    /// certificate chain and private key from PEM so assembly layers
    /// without a direct `rustls-pki-types` dependency (CLI trust,
    /// agent supervisor config files) can install the origin without
    /// new dependencies. Parse failures are coarse transport errors
    /// that never echo key material.
    pub fn with_listener_pem(
        self,
        chain_pem: &str,
        key_pem: &str,
        path: &str,
        lookup_key: impl Fn([u8; 16]) -> Option<VerifyingKey> + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(chain_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| invalid("invalid CDN origin certificate PEM"))?;
        if chain.is_empty() {
            return Err(invalid("invalid CDN origin certificate PEM"));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|_| invalid("invalid CDN origin key PEM"))?;
        self.with_listener(chain, key, path, lookup_key)
    }

    fn token(
        &self,
        target: &TunnelEndpoint,
        endpoint: &LogicalEndpoint,
    ) -> Result<HeaderValue, TransportError> {
        if let Some(credential) = &target.auth_credential {
            return token_header(credential);
        }
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| auth_error("missing CDN node credential"))?;
        let nonce = Uuid::new_v4();
        // Bind the token to the target origin authority AND path, matching
        // the Host header and listener-configured path the server verifies
        // against (audience = "{normalized_authority}|{path}").
        let path = endpoint.path.as_ref().map_or("/", |path| path.as_str());
        let audience = format!(
            "{}|{}",
            cdn_token::normalize_authority(endpoint.authority.as_str()),
            path
        );
        let credential = cdn_token::mint(
            &signer.key,
            signer.node_id,
            unix_now()?,
            nonce.as_bytes(),
            &audience,
        )
        .map_err(|_| auth_error("failed to sign CDN node credential"))?;
        token_header(credential.as_bytes())
    }
}

impl CdnWssTransportModule {
    async fn connect_outer(
        &self,
        target: &TunnelEndpoint,
        certificate: Option<HeaderValue>,
    ) -> Result<(std::net::SocketAddr, SessionStream), TransportError> {
        check_scheme(self.scheme(), &target.scheme)?;
        let endpoint = LogicalEndpoint::parse(target, self.scheme())?;
        let mut request = client_request(&endpoint)?;
        let name = server_name(target, &endpoint)?;
        let pin = parse_pin(target)?;
        if let Some(leaf) = certificate {
            request
                .headers_mut()
                .insert(HeaderName::from_static("x-relvo-node-certificate"), leaf);
        }
        let header = HeaderName::from_bytes(cdn_token::HEADER_NAME.as_bytes())
            .map_err(|_| auth_error("invalid CDN credential header name"))?;
        let credential = self.token(target, &endpoint)?;
        request.headers_mut().insert(header, credential);

        deadline(async {
            let tls = TlsConnector::from(Arc::clone(&self.client))
                .connect(name.clone(), endpoint.dial(target).await?)
                .await
                .map_err(tls_error)?;
            let conn = tls.get_ref().1;
            if conn.handshake_kind() == Some(HandshakeKind::Resumed) {
                reverify_server(self.verifier.as_ref(), conn.peer_certificates(), &name)?;
            }
            if let Some(pin) = pin {
                let (leaf, _) = peer_chain(conn.peer_certificates())?;
                verify_spki_pin(leaf.as_ref(), &pin).map_err(tls_error)?;
            }
            let peer = tls.get_ref().0.peer_addr()?;
            Ok((peer, upgrade_client(tls, request, None).await?))
        })
        .await
    }
}

#[async_trait]
impl TransportFactory for CdnWssTransportModule {
    fn scheme(&self) -> &'static str {
        "cdn_wss"
    }

    async fn connect(
        &self,
        target: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        let (peer, stream) = self.connect_outer(target, None).await?;
        Ok(session(peer, stream))
    }

    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        check_scheme(self.scheme(), &cfg.scheme)?;
        let listener = self
            .listener
            .as_ref()
            .ok_or_else(|| invalid("missing CDN origin configuration"))?;
        raw::listen(
            cfg.listen_addr,
            CdnAcceptor {
                tls: ServerTls::new(Arc::clone(&listener.tls), cfg)?,
                listener: Arc::clone(listener),
                nonces: Arc::clone(&self.nonces),
            },
        )
        .await
    }
}

struct CdnAcceptor {
    tls: ServerTls,
    listener: Arc<Listener>,
    nonces: Arc<NonceCache>,
}

#[async_trait]
impl AcceptedTransport for CdnAcceptor {
    async fn establish(&self, tcp: TcpStream) -> Result<SessionStream, TransportError> {
        upgrade_server_with_peer(
            self.tls.handshake(tcp).await?,
            &self.listener.path,
            |request| {
                verify_request(
                    request,
                    &self.listener.path,
                    &self.nonces,
                    self.listener.lookup_key.as_ref(),
                )
                .map(Some)
            },
        )
        .await
    }
}

fn verify_request(
    request: &http::Request<()>,
    path: &PathAndQuery,
    nonces: &NonceCache,
    lookup: impl FnOnce([u8; 16]) -> Option<VerifyingKey>,
) -> Option<Uuid> {
    let mut values = request.headers().get_all(cdn_token::HEADER_NAME).iter();
    let token = values
        .next()
        .filter(|value| value.len() <= TOKEN_LIMIT)
        .and_then(|value| value.to_str().ok())?;
    if values.next().is_some() {
        return None;
    }
    // Audience binds the normalized request Host to THIS
    // listener's configured path (not an arbitrary request URI
    // path), mirroring the mint side in `token`.
    let audience = request
        .headers()
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .map(|host| format!("{}|{}", cdn_token::normalize_authority(host), path.as_str()))?;
    let now = unix_now().ok()?;
    cdn_token::verify(token, now, &audience, nonces, lookup)
        .ok()
        .map(Uuid::from_bytes)
}

fn token_header(credential: &[u8]) -> Result<HeaderValue, TransportError> {
    if credential.is_empty() || credential.len() > TOKEN_LIMIT || !credential.is_ascii() {
        return Err(auth_error("invalid CDN node credential"));
    }
    let mut value = HeaderValue::from_bytes(credential)
        .map_err(|_| auth_error("invalid CDN node credential"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn unix_now() -> Result<i64, TransportError> {
    UnixTime::now()
        .as_secs()
        .try_into()
        .map_err(|_| auth_error("invalid UNIX timestamp"))
}

fn auth_error(reason: &str) -> TransportError {
    TransportError::Auth(reason.into())
}

fn ring_provider() -> Arc<CryptoProvider> {
    #[expect(deprecated, reason = "Relvo uses the ring provider exclusively")]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use relvo_crypto::{
        ca::{RootCa, root_store},
        ed25519::{generate_keypair, private_key_to_pem},
    };
    use rustls_pki_types::pem::PemObject;

    use super::*;

    #[test]
    fn listener_replacement_retains_its_authentication_state() {
        let now = SystemTime::now().into();
        let root = RootCa::generate("CDN test CA", now).unwrap();
        let roots = root_store(&root.certificate_pem()).unwrap();
        let configure = |factory: CdnWssTransportModule| {
            let origin = generate_keypair().unwrap();
            let cert = root
                .issue_node_for_key(
                    [1; 16],
                    &["cdn.example.test"],
                    &[],
                    now,
                    &origin.verifying_key(),
                )
                .unwrap();
            let pem = private_key_to_pem(&origin).unwrap();
            factory
                .with_listener(
                    vec![cert.der().clone()],
                    PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap(),
                    "/cdn",
                    |_| None,
                )
                .unwrap()
        };
        let original = configure(CdnWssTransportModule::new(roots.clone()).unwrap());
        let replacement = configure(original.clone());
        let independent = configure(CdnWssTransportModule::new(roots).unwrap());
        assert!(!Arc::ptr_eq(
            original.listener.as_ref().unwrap(),
            replacement.listener.as_ref().unwrap(),
        ));
        assert!(Arc::ptr_eq(&original.nonces, &replacement.nonces));
        assert!(!Arc::ptr_eq(&original.nonces, &independent.nonces));
    }
}
