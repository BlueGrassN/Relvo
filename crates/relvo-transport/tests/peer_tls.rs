//! Cross-root authentication must require both an assigned UUID and the
//! enrollment signing key. Either side can independently revoke the other.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use relvo_crypto::ca::{MtlsPeerPolicy, NodeCertificate, RootCa, node_dns_name};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex};
use relvo_crypto::ed25519::{SigningKey, generate_keypair, private_key_to_pem};
use relvo_transport::{ListenerConfig, TransportFactory, TunnelEndpoint, tls::TlsTransportModule};
use rustls_pki_types::{PrivateKeyDer, pem::PemObject};
use tokio::time::timeout;
use uuid::Uuid;

struct Site {
    node: Uuid,
    root: RootCa,
    panel: SigningKey,
    key: SigningKey,
    cert: NodeCertificate,
    crl: Arc<CrlVerifier>,
}

impl Site {
    fn new() -> Self {
        let node = Uuid::new_v4();
        let now = SystemTime::now().into();
        let root = RootCa::generate(&node.to_string(), now).unwrap();
        let key = generate_keypair().unwrap();
        let pem = private_key_to_pem(&key).unwrap();
        let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
        let issued = root
            .issue_node_for_key(*node.as_bytes(), &[], &[], now, &key.verifying_key())
            .unwrap();
        let cert = NodeCertificate::from_pem(&issued.pem(), der.secret_der()).unwrap();
        let panel = generate_keypair().unwrap();
        let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
        let site = Self {
            node,
            root,
            panel,
            key,
            cert,
            crl,
        };
        site.publish(1, &[]);
        site
    }

    fn publish(&self, version: u64, serials: &[String]) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let update =
            CrlSnapshot::sign(&self.panel, version, now.try_into().unwrap(), serials).unwrap();
        self.crl.update(&update).unwrap();
    }

    fn revoke(&self) {
        self.publish(
            2,
            &[certificate_serial_hex(self.cert.certificate_der().as_ref()).unwrap()],
        );
    }

    fn transport(&self, remote: &Self, expected: Uuid, key: &SigningKey) -> TlsTransportModule {
        TlsTransportModule::new_bound(
            &MtlsPeerPolicy::new(remote.crl.clone()),
            &remote.root.certificate_pem(),
            &self.cert,
            expected,
            key.verifying_key(),
        )
        .unwrap()
    }
}

async fn exchange(
    client: &TlsTransportModule,
    server: &TlsTransportModule,
    buyer: &Site,
    supplier: &Site,
) -> (bool, bool) {
    let name = node_dns_name(*supplier.node.as_bytes());
    let listener = server
        .listen(&ListenerConfig {
            scheme: "tls".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tls_server_name: Some(name.clone()),
            pro_extensions: HashMap::new(),
        })
        .await
        .unwrap();
    let target = TunnelEndpoint {
        scheme: "tls".into(),
        endpoint: listener.local_addr().unwrap().to_string(),
        via_endpoint: None,
        server_name: Some(name),
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    };
    timeout(Duration::from_secs(4), async {
        let (outbound, inbound) = tokio::join!(client.connect(&target), listener.accept_session());
        let accepted = inbound.unwrap();
        let incoming = accepted.open_stream().await;
        if incoming.is_ok() {
            assert_eq!(accepted.peer_node_id(), Some(buyer.node));
        }
        if let Ok(session) = &outbound {
            assert_eq!(session.peer_node_id(), Some(supplier.node));
        }
        (outbound.is_ok(), incoming.is_ok())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn two_enrollments_authenticate_with_independent_roots_and_crls() {
    for revoke_buyer in [true, false] {
        let buyer = Site::new();
        let supplier = Site::new();
        let client = buyer.transport(&supplier, supplier.node, &supplier.key);
        let server = supplier.transport(&buyer, buyer.node, &buyer.key);
        for _ in 0..2 {
            assert_eq!(
                exchange(&client, &server, &buyer, &supplier).await,
                (true, true)
            );
        }
        if revoke_buyer {
            buyer.revoke();
            assert!(!exchange(&client, &server, &buyer, &supplier).await.1);
        } else {
            supplier.revoke();
            assert!(!exchange(&client, &server, &buyer, &supplier).await.0);
        }
    }
}

#[tokio::test]
async fn a_trusted_leaf_with_another_key_or_uuid_cannot_open_a_stream() {
    let buyer = Site::new();
    let supplier = Site::new();
    let client = buyer.transport(&supplier, supplier.node, &supplier.key);
    let server = supplier.transport(&buyer, buyer.node, &buyer.key);
    for wrong in [
        buyer.transport(&supplier, supplier.node, &buyer.key),
        buyer.transport(&supplier, buyer.node, &supplier.key),
    ] {
        assert!(!exchange(&wrong, &server, &buyer, &supplier).await.0);
    }
    for wrong in [
        supplier.transport(&buyer, buyer.node, &supplier.key),
        supplier.transport(&buyer, supplier.node, &buyer.key),
    ] {
        assert!(!exchange(&client, &wrong, &buyer, &supplier).await.1);
    }
}
