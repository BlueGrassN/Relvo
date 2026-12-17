//! Production `wss://` control dialer: TCP/proxy staging
//! ([`TcpControlDialer::dial_tcp`]) → `tokio-rustls` TLS with the
//! SPKI-pinned mTLS client config ([`pinned_client_config`]).
//!
//! The dialer returns the TLS byte stream. The connection loop
//! (`conn::tungstenite`) performs the WebSocket handshake by passing
//! that stream to `client_async_with_config`. This keeps TLS setup
//! in `tokio-rustls` without using tungstenite's TLS helpers.
//!
//! Trust path for `wss://`: base private-CA verification (chain,
//! server name, CRL — bare-IP endpoints carry IP SANs and are still
//! name-checked) runs first, then [`PinnedServerCertVerifier`]
//! requires the leaf SPKI to match one of the per-dial pins when the
//! pin list is non-empty. There is no accept-any path. `ws://`
//! endpoints delegate unchanged to the plaintext staging dialer;
//! the ring `CryptoProvider` is selected explicitly by
//! `MtlsPeerPolicy` builders, so this module installs nothing.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use relvo_crypto::ca::MtlsPeerPolicy;
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::enroll::EnrolledIdentity;

use super::{
    BoxedControlStream, ControlDialer, DEFAULT_DIAL_TIMEOUT, Endpoint, ProxyDialError,
    TcpControlDialer, pinned_client_config,
};

/// Production control dialer serving both schemes: `wss://` gets
/// pinned mTLS over the TCP/proxy staging dialer, `ws://` delegates
/// to the plaintext staging dialer (loopback use).
#[derive(Debug)]
pub struct WssControlDialer {
    policy: Arc<MtlsPeerPolicy>,
    identity: Arc<EnrolledIdentity>,
    tcp: TcpControlDialer,
    tls_timeout: Duration,
}

impl WssControlDialer {
    /// Build with the default TLS-handshake budget
    /// ([`DEFAULT_DIAL_TIMEOUT`], applied on top of the staging
    /// dialer's own cumulative TCP/proxy timeout).
    #[must_use]
    pub fn new(
        policy: Arc<MtlsPeerPolicy>,
        identity: Arc<EnrolledIdentity>,
        tcp: TcpControlDialer,
    ) -> Self {
        Self::with_tls_timeout(policy, identity, tcp, DEFAULT_DIAL_TIMEOUT)
    }

    #[must_use]
    pub fn with_tls_timeout(
        policy: Arc<MtlsPeerPolicy>,
        identity: Arc<EnrolledIdentity>,
        tcp: TcpControlDialer,
        tls_timeout: Duration,
    ) -> Self {
        Self {
            policy,
            identity,
            tcp,
            tls_timeout,
        }
    }
}

impl ControlDialer for WssControlDialer {
    fn dial<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        pins: &'a [[u8; 32]],
    ) -> Pin<Box<dyn Future<Output = Result<BoxedControlStream, ProxyDialError>> + Send + 'a>> {
        Box::pin(async move {
            if endpoint.scheme != "wss" {
                return ControlDialer::dial(&self.tcp, endpoint, pins).await;
            }
            // Re-read the identity cell per dial: a silently
            // renewed certificate/CA takes effect on the next
            // connection attempt with no dialer re-assembly.
            let ca_bundle_pem = self.identity.ca_bundle_pem();
            let certificate = self.identity.certificate();
            let config =
                pinned_client_config(&self.policy, ca_bundle_pem.as_str(), &certificate, pins)?;
            let server_name = ServerName::try_from(endpoint.server_name.clone())
                .map_err(|_| ProxyDialError::InvalidConfig)?;
            let tcp_stream = self.tcp.dial_tcp(&endpoint.host, endpoint.port).await?;
            let connector = TlsConnector::from(Arc::new(config));
            let tls =
                tokio::time::timeout(self.tls_timeout, connector.connect(server_name, tcp_stream))
                    .await
                    .map_err(|_| ProxyDialError::Timeout)?
                    .map_err(|_| ProxyDialError::TlsHandshake)?;
            Ok(Box::new(tls) as BoxedControlStream)
        })
    }
}
