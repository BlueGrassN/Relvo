use std::collections::HashMap;
use std::net::SocketAddr;

use async_trait::async_trait;
use bytes::Bytes;
use relvo_transport::{BoxedStream, TransportError, TunnelEndpoint, TunnelSession};

struct StreamOnlySession;

#[async_trait]
impl TunnelSession for StreamOnlySession {
    async fn open_stream(&self) -> Result<BoxedStream, TransportError> {
        Err(TransportError::Closed)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn is_multiplexed(&self) -> bool {
        false
    }

    async fn close(&self) -> Result<(), TransportError> {
        Ok(())
    }
}

#[test]
fn stream_only_session_reports_no_native_datagram_capability() {
    let session: &dyn TunnelSession = &StreamOnlySession;

    assert!(!session.supports_native_datagram());
    assert_eq!(session.max_datagram_size(), None);
}

#[test]
fn stream_only_session_reports_no_peer_node_id_by_default() {
    let session: &dyn TunnelSession = &StreamOnlySession;

    assert_eq!(session.peer_node_id(), None);
}

#[test]
fn tunnel_endpoint_debug_redacts_auth_credential() {
    let secret = Bytes::from_static(b"super-secret-token-value");
    let mut endpoint = TunnelEndpoint {
        scheme: "tls".into(),
        endpoint: "node.invalid:9443".into(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: Some(secret.clone()),
        pro_extensions: HashMap::new(),
    };
    let rendered = format!("{endpoint:?}");
    assert!(!rendered.contains("super-secret-token-value"), "{rendered}");
    assert!(rendered.contains("[REDACTED]"), "{rendered}");

    endpoint.auth_credential = None;
    let rendered = format!("{endpoint:?}");
    assert!(!rendered.contains("[REDACTED]"), "{rendered}");
}

#[tokio::test]
async fn stream_only_session_returns_typed_unsupported_for_datagram_io() {
    let session: &dyn TunnelSession = &StreamOnlySession;

    let sent = session.send_datagram(Bytes::from_static(b"payload")).await;
    assert!(matches!(sent, Err(TransportError::Unsupported)));

    let received = session.recv_datagram().await;
    assert!(matches!(received, Err(TransportError::Unsupported)));
}
