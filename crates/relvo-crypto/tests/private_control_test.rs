use chrono::{Duration, Utc};
use relvo_crypto::ca::{RootCa, verify_control_node};
use relvo_crypto::{ed25519, pinning, provisioned};
use rustls::pki_types::ServerName;
use x509_parser::parse_x509_certificate;

#[test]
fn control_is_server_only_and_pins_survive_renewal_but_are_scoped_to_the_endpoint() {
    let now = Utc::now();
    let root = RootCa::generate("control test root", now).unwrap();
    let secret = relvo_crypto::Zeroizing::new([3_u8; 32]);
    let server = root
        .issue_control_server(&secret, "epoch", "panel.test", now)
        .unwrap();
    let der = server.certificate_der();
    let leaf = parse_x509_certificate(der.as_ref()).unwrap().1;
    let usage = leaf.extended_key_usage().unwrap().unwrap();
    assert!(usage.value.server_auth && !usage.value.client_auth);
    assert_eq!(
        leaf.subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .len(),
        1
    );
    let parsed = rustls::server::ParsedCertificate::try_from(der).unwrap();
    rustls::client::verify_server_name(&parsed, &ServerName::try_from("panel.test").unwrap())
        .unwrap();
    assert!(provisioned::verify_assigned_node(&server, [0; 16]).is_err());
    let pin = pinning::spki_sha256(der).unwrap();
    for (epoch, host, same) in [
        ("epoch", "panel.test", true),
        ("epoch", "other.test", false),
        ("new", "panel.test", false),
    ] {
        let other = root
            .issue_control_server(&secret, epoch, host, now + Duration::days(2))
            .unwrap();
        assert_ne!(der, other.certificate_der());
        assert_eq!(
            pinning::verify_spki_pin(other.certificate_der(), &pin).is_ok(),
            same
        );
    }
    assert!(
        root.issue_control_server(&secret, "epoch", "*.test", now)
            .is_err()
    );
    assert!(
        root.issue_control_server(&secret, "epoch", "a.node.relvo.internal", now)
            .is_err()
    );
}

#[test]
fn m_tls_assignment_is_bound_to_the_current_node_key_and_subject() {
    let now = Utc::now();
    let root = RootCa::generate("control test root", now).unwrap();
    let key = ed25519::generate_keypair().unwrap().verifying_key();
    let other = ed25519::generate_keypair().unwrap().verifying_key();
    let leaf = root
        .issue_node_for_key([1; 16], &[], &[], now, &key)
        .unwrap();
    verify_control_node(leaf.der(), [1; 16], &key).unwrap();
    assert!(verify_control_node(leaf.der(), [1; 16], &other).is_err());
    assert!(verify_control_node(leaf.der(), [2; 16], &key).is_err());
}

#[test]
fn control_issuer_is_identified_by_signature_across_same_name_roots() {
    let now = Utc::now();
    let old = RootCa::generate("cluster root", now).unwrap();
    let active = RootCa::generate("cluster root", now).unwrap();
    let node = old.issue_node([1; 16], &[], &[], now).unwrap();
    assert!(old.signed_control_leaf(node.certificate_der()).unwrap());
    assert!(!active.signed_control_leaf(node.certificate_der()).unwrap());
    assert!(old.signed_control_leaf(&[]).is_err());
    let mut tampered = node.certificate_der().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(!old.signed_control_leaf(&tampered).unwrap());
}

#[test]
fn control_authority_identifier_matches_the_issuer_after_reload() {
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::oid_registry::{
        OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
    };

    let now = Utc::now();
    let root = RootCa::generate("control test root", now).unwrap();
    let reloaded = RootCa::from_pem(&root.certificate_pem(), &root.private_key_der()).unwrap();
    let issuer = parse_x509_certificate(root.certificate_der()).unwrap().1;
    let ski = issuer
        .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .unwrap()
        .expect("issuer subject key identifier");
    let ParsedExtension::SubjectKeyIdentifier(subject) = ski.parsed_extension() else {
        panic!("invalid issuer subject key identifier");
    };
    assert_ne!(subject.0, []);

    let secret = relvo_crypto::Zeroizing::new([3_u8; 32]);
    let [pin, reloaded_pin] = [&root, &reloaded].map(|ca| {
        let server = ca
            .issue_control_server(&secret, "epoch", "panel.test", now)
            .unwrap();
        let leaf = parse_x509_certificate(server.certificate_der()).unwrap().1;
        let aki = leaf
            .get_extension_unique(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
            .unwrap()
            .expect("control authority key identifier");
        let ParsedExtension::AuthorityKeyIdentifier(authority) = aki.parsed_extension() else {
            panic!("invalid control authority key identifier");
        };
        assert_eq!(authority.key_identifier.as_ref(), Some(subject));
        pinning::spki_sha256(server.certificate_der()).unwrap()
    });
    assert_eq!(pin, reloaded_pin);
}
