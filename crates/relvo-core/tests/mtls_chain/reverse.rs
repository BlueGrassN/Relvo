//! Registration and forwarding can see different quota-filtered rule sets.
use super::{
    BIND,
    route::{certificates, name, node},
};
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::{TunnelListener, TunnelPolicy, TunnelServerModule};
use relvo_core::{CoreError, ListenerConfig, TunnelEndpoint};
use relvo_transport::frame::{FLAG_REVERSE_DIR, FrameCmd, RvFrameHeader, write_header};
use relvo_transport::registry::TransportRegistry;
use relvo_transport::reverse::{Connection, ReversePool};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;

#[path = "return_capacity.rs"]
mod return_capacity;
#[path = "returned_origin.rs"]
mod returned_origin;

const ACTIVE: Uuid = super::route::RULE;
const WITHHELD: Uuid = Uuid::from_u128(1);
const WAIT: Duration = Duration::from_secs(3);

struct Deny;
impl TunnelPolicy for Deny {}

struct Ingress {
    pool: ReversePool,
    server: TunnelServerModule,
    listener: TunnelListener,
    endpoint: TunnelEndpoint,
    client: TransportRegistry,
}

impl Ingress {
    async fn new(exit: u8) -> Self {
        let registry = certificates();
        Self::with_registries(registry(0), registry(exit)).await
    }

    async fn with_registries(registry: TransportRegistry, client: TransportRegistry) -> Self {
        let pool = ReversePool::default();
        let server =
            TunnelServerModule::new(registry, DnsResolver::new().unwrap(), Arc::new(Deny), None)
                .with_concurrency_limit(1)
                .with_reverse_paths(
                    pool.clone(),
                    [(
                        ACTIVE,
                        relvo_transport::reverse::ReturnPeer::new(node(1), "tls"),
                    )]
                    .into(),
                    HashMap::new(),
                );
        let listener = server
            .listen(&ListenerConfig {
                scheme: "tls".into(),
                listen_addr: BIND.parse().unwrap(),
                tls_server_name: Some(name(0)),
                pro_extensions: HashMap::new(),
            })
            .await
            .unwrap();
        let TunnelListener::Transport(bound) = &listener else {
            unreachable!()
        };
        let endpoint = TunnelEndpoint {
            scheme: "tls".into(),
            endpoint: bound.local_addr().unwrap().to_string(),
            server_name: Some(name(0)),
            via_endpoint: None,
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: HashMap::new(),
        };
        Self {
            pool,
            server,
            listener,
            endpoint,
            client,
        }
    }

    async fn send(
        &self,
        registration: Option<Uuid>,
    ) -> (Connection, JoinHandle<Result<(), CoreError>>) {
        let (task, session) = tokio::join!(
            self.server.accept(&self.listener),
            self.client.connect_hop(&self.endpoint, node(0)),
        );
        let session = session.unwrap();
        let mut stream = session.open_stream().await.unwrap();
        let header = RvFrameHeader {
            flags: if registration.is_some() {
                FLAG_REVERSE_DIR
            } else {
                0
            },
            rule_id: registration.unwrap_or(ACTIVE),
            cmd: FrameCmd::TcpConnect,
            hop_ttl: 1,
            target: if registration.is_some() {
                "relvo-return-v1"
            } else {
                "example.org:443"
            }
            .into(),
            plan: None,
            grant: None,
        };
        write_header(&mut stream, &header).await.unwrap();
        stream.flush().await.unwrap();
        ((stream, session), task.unwrap())
    }
}

#[tokio::test]
async fn a_signed_revocation_withdraws_idle_tls_only_before_handoff() {
    use relvo_crypto::{
        ca::{MtlsPeerPolicy, RootCa},
        crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex},
        ed25519::generate_keypair,
    };
    use relvo_transport::{tls::TlsTransportModule, wss::WssTransportModule};

    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("return registration test", now).unwrap();
    let panel = generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    let publish = |version, serials: &[String]| {
        crl.update(&CrlSnapshot::sign(&panel, version, now.timestamp(), serials).unwrap())
            .unwrap();
    };
    publish(1, &[]);
    let policy = MtlsPeerPolicy::new(crl.clone());
    let make = |id| {
        let cert = root
            .issue_node(node(id).into_bytes(), &[&name(id)], &[], now)
            .unwrap();
        let serial = certificate_serial_hex(cert.certificate_der().as_ref()).unwrap();
        let tls = TlsTransportModule::new(&policy, &root.certificate_pem(), &cert).unwrap();
        let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
        let mut registry = TransportRegistry::new();
        registry.register_private(tls, wss);
        (registry, serial)
    };
    let (entry, entry_serial) = make(0);
    let (exit, exit_serial) = make(1);
    let ingress = Ingress::with_registries(entry, exit).await;
    timeout(WAIT, async {
        let key = relvo_transport::reverse::ReturnPeer::new(node(1), "tls");
        let ((mut remote, exit_session), opened) = ingress.send(Some(ACTIVE)).await;
        let (mut stream, entry_session) = ingress.pool.take(key.clone(), ACTIVE).await;
        opened.await.unwrap().unwrap();
        let (_idle, parked) = ingress.send(Some(ACTIVE)).await;
        // A second ordinary frame passing the sole permit proves that the
        // preceding registration has completed its mutual TLS handshake.
        let (_client, ordinary) = ingress.send(None).await;
        assert!(matches!(
            ordinary.await.unwrap(),
            Err(CoreError::RouteNotFound(ACTIVE))
        ));
        publish(2, std::slice::from_ref(&exit_serial));
        tokio::select! {
            result=parked => assert!(matches!(result.unwrap(), Err(CoreError::PolicyDenied(_)))),
            _=ingress.pool.take(key, ACTIVE) => panic!("revoked exit received a new flow"),
        }
        assert!(!entry_session.return_valid().await);
        assert!(exit_session.return_valid().await);
        publish(3, &[exit_serial, entry_serial]);
        assert!(!exit_session.return_valid().await);
        stream.write_all(b"live").await.unwrap();
        stream.flush().await.unwrap();
        let mut data = [0; 4];
        remote.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"live");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn withheld_registration_rule_does_not_block_an_active_rule() {
    timeout(WAIT, async {
        let ingress = Ingress::new(1).await;
        let ((mut exit, _session), task) = ingress.send(Some(WITHHELD)).await;
        let (mut stream, session) = ingress
            .pool
            .take(
                relvo_transport::reverse::ReturnPeer::new(node(1), "tls"),
                ACTIVE,
            )
            .await;
        task.await.unwrap().unwrap();
        assert_eq!(session.peer_node_id(), Some(node(1)));
        stream.write_all(b"ok").await.unwrap();
        stream.flush().await.unwrap();
        let mut bytes = [0; 2];
        exit.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ok");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn registration_still_requires_an_assigned_peer_and_each_use_an_assigned_rule() {
    timeout(WAIT, async {
        let stranger = Ingress::new(2).await;
        let (_client, task) = stranger.send(Some(ACTIVE)).await;
        assert!(matches!(
            task.await.unwrap(),
            Err(CoreError::PolicyDenied(_))
        ));

        let ingress = Ingress::new(1).await;
        let (_client, task) = ingress.send(Some(ACTIVE)).await;
        tokio::select! {
            _ = ingress.pool.take(relvo_transport::reverse::ReturnPeer::new(node(1),"tls"), WITHHELD) => panic!("withheld rule received a socket"),
            result = task => assert!(matches!(result.unwrap(), Err(CoreError::PolicyDenied(_)))),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn parked_connection_leaves_the_only_forward_permit_available() {
    timeout(WAIT, async {
        let ingress = Ingress::new(1).await;
        let (_exit, parked) = ingress.send(Some(ACTIVE)).await;
        let (_client, ordinary) = ingress.send(None).await;
        // The ordinary frame must reach dispatch while the parked socket stays usable.
        assert!(matches!(
            ordinary.await.unwrap(),
            Err(CoreError::RouteNotFound(ACTIVE))
        ));
        let _connection = ingress
            .pool
            .take(
                relvo_transport::reverse::ReturnPeer::new(node(1), "tls"),
                ACTIVE,
            )
            .await;
        parked.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
