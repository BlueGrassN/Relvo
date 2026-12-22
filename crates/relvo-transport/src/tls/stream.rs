use super::{Carrier, ServerName, TlsTransportModule, UnixTime, peer_chain, reverify_server};

/// Keep the authenticated certificate chain in rustls. Idle connection
/// checks use the current policy and borrow the original handshake chain.
pub(crate) struct PrivateStream {
    pub(crate) io: tokio_rustls::TlsStream<Carrier>,
    pub(super) module: TlsTransportModule,
    pub(super) server_name: Option<ServerName<'static>>,
}

impl PrivateStream {
    pub(crate) fn return_valid(&self) -> bool {
        let Ok(policy) = self.module.current() else {
            return false;
        };
        let chain = self.io.get_ref().1.peer_certificates();
        if let Some(name) = &self.server_name {
            return reverify_server(policy.client.server_verifier.as_ref(), chain, name).is_ok();
        }
        let Ok((leaf, intermediates)) = peer_chain(chain) else {
            return false;
        };
        policy
            .client_verifier
            .verify_client_cert(leaf, intermediates, UnixTime::now())
            .is_ok()
    }
}
