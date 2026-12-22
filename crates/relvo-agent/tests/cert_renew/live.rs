//! Keep listeners, dialers and established sockets across a real renewal.
use super::*;
use relvo_agent::enroll::EnrolledIdentity;
use relvo_crypto::{
    ca::{MtlsPeerPolicy, dual_ca_bundle, node_dns_name},
    crl::{CrlSnapshot, CrlVerifier},
};
use relvo_transport::{
    BoxedSessionAcceptor, BoxedStream, ListenerConfig, TunnelEndpoint, registry::TransportRegistry,
    tls::TlsTransportModule, wss::WssTransportModule,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn response(
    id: &EnrolledIdentity,
    ca: &RootCa,
    at: SystemTime,
    bundle: String,
) -> CertRenewResponse {
    let leaf = ca
        .issue_node_for_key(
            *NODE_ID.as_bytes(),
            &[],
            &[],
            at.into(),
            &id.signing_key.verifying_key(),
        )
        .unwrap();
    CertRenewResponse {
        cert_pem: leaf.pem(),
        ca_bundle_pem: bundle,
        ..Default::default()
    }
}

#[test]
fn renewal_checks_issuer_overlap_active_signer_time_and_monotonicity_before_persist() {
    let now = SystemTime::now();
    let (base, _, config, root, _) = near_expiry_identity(now - Duration::from_hours(48));
    let identity = load(&config, &base);
    let original = identity.serial_hex();
    let next = RootCa::generate("next issuer", now.into()).unwrap();
    let both = dual_ca_bundle(&next, Some(&root));
    for invalid in [
        response(&identity, &next, now, root.certificate_pem()),
        response(&identity, &next, now, next.certificate_pem()),
        response(&identity, &root, now, both.clone()),
        response(
            &identity,
            &root,
            now - Duration::from_hours(72),
            root.certificate_pem(),
        ),
        response(
            &identity,
            &root,
            now + Duration::from_hours(1),
            root.certificate_pem(),
        ),
        response(&identity, &root, now, String::new()),
    ] {
        assert!(apply_response(&identity, &invalid, &config, &base).is_err());
        assert_eq!(identity.serial_hex(), original);
        assert_eq!(load(&config, &base).serial_hex(), original);
    }
    let endpoints = config.identity.endpoints_path(&base);
    std::fs::write(&endpoints, "wss://rotated.example:443\n").unwrap();
    let valid = response(&identity, &next, now, both);
    apply_response(&identity, &valid, &config, &base).unwrap();
    assert!(apply_response(&identity, &valid, &config, &base).is_err());
    assert_eq!(load(&config, &base).serial_hex(), identity.serial_hex());
    assert_eq!(
        std::fs::read_to_string(&endpoints).unwrap(),
        "wss://rotated.example:443\n"
    );
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn failed_leaf_persist_restores_the_previous_ca_and_keeps_live_identity() {
    let now = SystemTime::now();
    let (base, _, mut config, root, _) = near_expiry_identity(now - Duration::from_hours(48));
    let identity = load(&config, &base);
    let old = identity.serial_hex();
    let next = RootCa::generate("next issuer", now.into()).unwrap();
    let valid = response(&identity, &next, now, dual_ca_bundle(&next, Some(&root)));
    // Renaming the leaf onto an existing directory always fails.
    config.identity.cert_file = Some(base.join("state"));
    assert!(apply_response(&identity, &valid, &config, &base).is_err());
    config.identity.cert_file = None;
    assert_eq!(identity.serial_hex(), old);
    let stored = load(&config, &base);
    assert_eq!(stored.serial_hex(), old);
    assert_eq!(stored.ca_bundle_pem().as_str(), root.certificate_pem());
    let _ = std::fs::remove_dir_all(base);
}

fn registry(tls: TlsTransportModule) -> TransportRegistry {
    let mut registry = TransportRegistry::new();
    let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
    registry.register_private(tls, wss);
    registry
}

fn peer(policy: &MtlsPeerPolicy, ca: &RootCa, node: Uuid) -> TransportRegistry {
    let cert = ca
        .issue_node(*node.as_bytes(), &[], &[], SystemTime::now().into())
        .unwrap();
    registry(TlsTransportModule::new(policy, &ca.certificate_pem(), &cert).unwrap())
}

async fn listen(registry: &TransportRegistry, scheme: &str, node: Uuid) -> BoxedSessionAcceptor {
    registry
        .listen(&ListenerConfig {
            scheme: scheme.into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tls_server_name: Some(node_dns_name(*node.as_bytes())),
            pro_extensions: std::collections::HashMap::new(),
        })
        .await
        .unwrap()
}

async fn dial(
    registry: &TransportRegistry,
    scheme: &str,
    accept: &BoxedSessionAcceptor,
    node: Uuid,
) -> (BoxedStream, BoxedStream) {
    let target = TunnelEndpoint {
        scheme: scheme.into(),
        endpoint: accept.local_addr().unwrap().to_string(),
        server_name: Some(node_dns_name(*node.as_bytes())),
        pinned_spki_sha256: None,
        auth_credential: None,
        via_endpoint: None,
        pro_extensions: std::collections::HashMap::new(),
    };
    let (client, server) =
        tokio::try_join!(registry.connect_hop(&target, node), accept.accept_session(),).unwrap();
    (
        client.open_stream().await.unwrap(),
        server.open_stream().await.unwrap(),
    )
}

async fn transfer((client, server): &mut (BoxedStream, BoxedStream), payload: &[u8]) {
    client.write_all(payload).await.unwrap();
    client.flush().await.unwrap();
    let mut seen = vec![0; payload.len()];
    server.read_exact(&mut seen).await.unwrap();
    assert_eq!(seen, payload);
}

async fn rotate(scheme: &str) {
    let now = SystemTime::now();
    let (base, _, config, old, _) = near_expiry_identity(now - Duration::from_hours(48));
    let local = load(&config, &base);
    let retired_serial = local.serial_hex();
    let panel = generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    crl.update(&CrlSnapshot::sign(&panel, 1, now_unix(), &[]).unwrap())
        .unwrap();
    let policy = MtlsPeerPolicy::new(crl.clone());
    let agent = registry(local.tunnel_tls(&policy).unwrap());
    let receiver = listen(&agent, scheme, NODE_ID).await;
    let peer_id = Uuid::from_u128(2);
    let initial = peer(&policy, &old, peer_id);
    let mut existing = dial(&initial, scheme, &receiver, NODE_ID).await;
    transfer(&mut existing, b"before").await;
    let first_target = listen(&initial, scheme, peer_id).await;
    let mut outgoing = dial(&agent, scheme, &first_target, peer_id).await;
    transfer(&mut outgoing, b"original client").await;

    let next = RootCa::generate("next issuer", now.into()).unwrap();
    let response = response(&local, &next, now, dual_ca_bundle(&next, Some(&old)));
    apply_response(&local, &response, &config, &base).unwrap();
    crl.update(&CrlSnapshot::sign(&panel, 2, now_unix(), &[retired_serial]).unwrap())
        .unwrap();
    // This peer trusts ONLY the new issuer. The very same bound socket
    // and cached dialer must present the refreshed credential both ways.
    let fresh = peer(&policy, &next, peer_id);
    let mut incoming = dial(&fresh, scheme, &receiver, NODE_ID).await;
    transfer(&mut incoming, b"renewed server").await;
    let acceptor = listen(&fresh, scheme, peer_id).await;
    let mut dialed = dial(&agent, scheme, &acceptor, peer_id).await;
    transfer(&mut dialed, b"renewed client").await;
    transfer(&mut existing, b"still open").await;
    transfer(&mut outgoing, b"still connected").await;
    let _ = std::fs::remove_dir_all(base);
}

#[tokio::test]
async fn live_tls_and_wss_observe_dual_root_renewal_in_both_directions_without_rebinding() {
    for scheme in ["tls", "wss"] {
        tokio::time::timeout(Duration::from_secs(10), rotate(scheme))
            .await
            .unwrap();
    }
}
