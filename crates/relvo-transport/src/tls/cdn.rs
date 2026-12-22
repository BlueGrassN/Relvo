//! The CDN terminates only the public TLS layer. Every private stream
//! still authenticates the two assigned nodes with the live CA and CRL.
use super::{
    PeerChecks, ServerTls, TlsTransportModule, parse_pin, peer_node_id_from_chain, reverify_server,
    tls_error,
};
use crate::{TransportError, TunnelEndpoint, raw::SessionStream, wss::WebSocketBytes};
use relvo_crypto::{
    ca::{node_dns_name, verify_control_node},
    ed25519::VerifyingKey,
};
use rustls::HandshakeKind;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

fn mismatch() -> TransportError {
    TransportError::Auth("invalid enrolled CDN peer".into())
}

impl TlsTransportModule {
    pub(crate) fn verify_upgrade_leaf(
        &self,
        der: &[u8],
        claimed: [u8; 16],
        key: &VerifyingKey,
    ) -> Result<(), TransportError> {
        let leaf = CertificateDer::from(der);
        let config = self.current()?;
        config
            .client_verifier
            .verify_client_cert(&leaf, &[], UnixTime::now())
            .map_err(tls_error)?;
        verify_control_node(der, claimed, key).map_err(tls_error)?;
        let chain = Some(std::slice::from_ref(&leaf));
        if peer_node_id_from_chain(chain) != Some(Uuid::from_bytes(claimed)) {
            return Err(mismatch());
        }
        if let Some(bound) = config.bound {
            bound.verify(chain)?;
        }
        Ok(())
    }

    pub(crate) async fn dial_cdn(
        &self,
        bytes: WebSocketBytes,
        target: &TunnelEndpoint,
        expected: Uuid,
    ) -> Result<SessionStream, TransportError> {
        let name = ServerName::try_from(node_dns_name(*expected.as_bytes())).map_err(tls_error)?;
        let config = self.current()?;
        let client = config.client(PeerChecks {
            expected_node: Some(expected),
            pin: parse_pin(target)?,
        });
        let stream = TlsConnector::from(client.config)
            .connect(name.clone(), bytes)
            .await
            .map_err(tls_error)?;
        let conn = stream.get_ref().1;
        let chain = conn.peer_certificates();
        if conn.handshake_kind() == Some(HandshakeKind::Resumed) {
            reverify_server(client.server_verifier.as_ref(), chain, &name)?;
        }
        if let Some(bound) = config.bound {
            bound.verify(chain)?;
        }
        if peer_node_id_from_chain(chain) != Some(expected) {
            return Err(mismatch());
        }
        Ok(SessionStream::Plain(Box::new(stream), Some(expected)))
    }

    pub(crate) async fn accept_cdn(
        &self,
        bytes: WebSocketBytes,
        node: Uuid,
        key: &VerifyingKey,
    ) -> Result<SessionStream, TransportError> {
        let config = self.current()?;
        let server = ServerTls {
            config: config.server.clone(),
            expected_sni: None,
        };
        let stream = server.handshake(bytes).await?;
        let chain = stream.get_ref().1.peer_certificates();
        let leaf = chain.and_then(|c| c.first()).ok_or_else(mismatch)?;
        // Bind both identities, including on ticket resumption and after a
        // certificate rotation between the Upgrade and the private handshake.
        self.verify_upgrade_leaf(leaf.as_ref(), *node.as_bytes(), key)?;
        Ok(SessionStream::Plain(Box::new(stream), Some(node)))
    }
}
