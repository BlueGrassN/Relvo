#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use relvo_crypto::ca::node_dns_name;
use relvo_transport::registry::{TransportRegistry, validate_assigned_address};
use relvo_transport::{
    BoxedSessionAcceptor, BoxedStream, ListenerConfig, TransportError, TransportFactory,
    TunnelEndpoint, TunnelSession,
};
use uuid::Uuid;

const PEER: Uuid = Uuid::from_u128(41);
const SCHEME: &str = "assigned";

struct Session {
    node: Option<Uuid>,
    closed: AtomicBool,
}

#[async_trait]
impl TunnelSession for Session {
    async fn open_stream(&self) -> Result<BoxedStream, TransportError> {
        panic!("assignment must precede data")
    }
    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }
    fn peer_node_id(&self) -> Option<Uuid> {
        self.node
    }
    fn is_multiplexed(&self) -> bool {
        true
    }
    async fn close(&self) -> Result<(), TransportError> {
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

struct Factory(Arc<Session>);

#[async_trait]
impl TransportFactory for Factory {
    fn scheme(&self) -> &'static str {
        SCHEME
    }
    async fn connect(&self, _: &TunnelEndpoint) -> Result<Arc<dyn TunnelSession>, TransportError> {
        Ok(self.0.clone())
    }
    async fn listen(&self, _: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        Err(TransportError::Unsupported)
    }
}

fn endpoint() -> TunnelEndpoint {
    TunnelEndpoint {
        endpoint: "node.example:443".into(),
        scheme: SCHEME.into(),
        server_name: Some(node_dns_name(*PEER.as_bytes())),
        via_endpoint: None,
        auth_credential: None,
        pinned_spki_sha256: None,
        pro_extensions: std::collections::HashMap::new(),
    }
}

#[tokio::test]
async fn assignment_alone_never_enables_preparation_return_or_udp() {
    let mut registry = TransportRegistry::new();
    let session = Arc::new(Session {
        node: Some(PEER),
        closed: AtomicBool::new(false),
    });
    let factory = Arc::new(Factory(session.clone()));
    registry.register_assigned_stream(factory.clone()).unwrap();
    assert!(registry.is_assigned_stream(SCHEME));
    assert!(!registry.is_assigned_udp(SCHEME));
    assert_eq!(registry.return_capacity(SCHEME), 0);
    assert!(factory.prepare_peer(endpoint(), PEER).is_none());
    assert!(!session.return_valid().await);
    let (io, _other) = tokio::io::duplex(8);
    assert!(matches!(
        session.udp_mux(Box::new(io), true),
        Err(TransportError::Unsupported)
    ));
}

#[tokio::test]
async fn assigned_registration_rejects_missing_nil_or_different_nodes_and_closes_before_data() {
    let mut registry = TransportRegistry::new();
    for node in [
        None,
        Some(Uuid::nil()),
        Some(Uuid::from_u128(42)),
        Some(PEER),
    ] {
        let session = Arc::new(Session {
            node,
            closed: AtomicBool::new(false),
        });
        let factory = Arc::new(Factory(session.clone()));
        registry.register_or_replace(factory.clone());
        assert!(!registry.is_assigned_stream(SCHEME));
        assert!(matches!(
            registry.connect_hop(&endpoint(), PEER).await,
            Err(TransportError::Auth(_))
        ));
        registry.register_assigned_stream(factory.clone()).unwrap();
        registry.register(factory);
        assert!(registry.is_assigned_stream(SCHEME));
        let result = registry.connect_hop(&endpoint(), PEER).await;
        if node == Some(PEER) {
            assert_eq!(result.unwrap().peer_node_id(), node);
        } else {
            assert!(matches!(result, Err(TransportError::Auth(_))));
        }
        assert_eq!(session.closed.load(Ordering::SeqCst), node != Some(PEER));
    }
    assert!(
        registry
            .register_assigned_stream(Arc::new(relvo_transport::raw::RawTransportModule))
            .is_err()
    );
}

#[test]
fn assigned_address_requires_bare_authority_and_exact_certificate_name() {
    let mut target = endpoint();
    for valid in ["node.example:443", "127.0.0.1:443", "[::1]:443"] {
        target.endpoint = valid.into();
        validate_assigned_address(&target, PEER).unwrap();
    }
    for bad in [
        "a@b:443",
        "a:443/path",
        "a:0",
        "a:",
        "tls://a:443",
        "[::1%1]:443",
        "a:443?u",
    ] {
        target.endpoint = bad.into();
        assert!(validate_assigned_address(&target, PEER).is_err(), "{bad}");
    }
    assert!(validate_assigned_address(&endpoint(), Uuid::nil()).is_err());
    assert!(validate_assigned_address(&endpoint(), Uuid::from_u128(42)).is_err());
    for bad in [
        TunnelEndpoint {
            server_name: None,
            ..endpoint()
        },
        TunnelEndpoint {
            via_endpoint: Some("alternate:443".into()),
            ..endpoint()
        },
        TunnelEndpoint {
            auth_credential: Some(vec![1].into()),
            ..endpoint()
        },
        TunnelEndpoint {
            pinned_spki_sha256: Some("abc".into()),
            ..endpoint()
        },
    ] {
        assert!(validate_assigned_address(&bad, PEER).is_err());
    }
}
