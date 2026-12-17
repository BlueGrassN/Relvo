use chrono::Utc;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose,
};
use relvo_crypto::{
    CryptoError,
    ca::{NodeCertificate, RootCa, node_dns_name},
    provisioned::{ca_roots, verify_assigned_node},
};

const ASSIGNED: [u8; 16] = [0xab; 16];
const OTHER: [u8; 16] = [0xcd; 16];

fn subject(name: Option<&str>) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    if let Some(name) = name {
        params.distinguished_name.push(DnType::CommonName, name);
    }
    params
}

fn ca_params(name: &str, usages: Vec<KeyUsagePurpose>) -> CertificateParams {
    let mut params = subject(Some(name));
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = usages;
    params
}

fn pem(params: &CertificateParams) -> (String, KeyPair) {
    let key = KeyPair::generate().unwrap();
    (params.self_signed(&key).unwrap().pem(), key)
}

fn identity(params: &CertificateParams) -> NodeCertificate {
    let (cert, key) = pem(params);
    NodeCertificate::from_pem(&cert, &key.serialize_der()).unwrap()
}

fn assert_tls_error<T>(result: Result<T, CryptoError>, expected: &str) {
    let Err(CryptoError::Tls(reason)) = result else {
        panic!("expected TLS error: {expected}");
    };
    assert_eq!(reason, expected);
}

const BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
const KEY_USAGE: &[u64] = &[2, 5, 29, 15];

fn extension(oid: &[u64], value: &[u8]) -> CustomExtension {
    CustomExtension::from_oid_content(oid, value.to_vec())
}

fn assert_role_error(params: &CertificateParams, expected: &str) {
    let (cert, key) = pem(params);
    let node = NodeCertificate::from_pem(&cert, &key.serialize_der()).unwrap();
    assert_tls_error(ca_roots(&cert), expected);
    assert_tls_error(verify_assigned_node(&node, ASSIGNED), expected);
}

#[test]
fn rotating_bundle_accepts_project_and_external_ca_profiles() {
    let retiring = RootCa::generate("Retiring", Utc::now()).unwrap();
    // Neither CDN CA uses the project's Ed25519/pathLen=0/cRLSign profile.
    for usages in [vec![], vec![KeyUsagePurpose::KeyCertSign]] {
        let mut active = ca_params("Active", usages);
        active
            .distinguished_name
            .push(DnType::OrganizationName, "CDN");
        let (active, _) = pem(&active);
        let retiring = retiring.certificate_pem();
        let bundle = format!("\n{retiring}\n{active}\n");
        let roots = ca_roots(&bundle).unwrap();
        assert_eq!(roots.len(), 2);
        assert_eq!(roots.roots[0], ca_roots(&retiring).unwrap().roots[0]);
        assert_eq!(roots.roots[1], ca_roots(&active).unwrap().roots[0]);
    }
}

#[test]
fn every_anchor_must_be_a_ca_with_permitted_key_usage() {
    let (good, _) = pem(&ca_params("Good", vec![]));
    let (leaf, _) = pem(&subject(Some("A leaf")));
    for bundle in [format!("{good}\n{leaf}"), format!("{leaf}\n{good}")] {
        assert_tls_error(ca_roots(&bundle), "CA bundle contains a non-CA certificate");
    }
    let (bad_usage, _) = pem(&ca_params("Cannot sign", vec![KeyUsagePurpose::CrlSign]));
    assert_tls_error(ca_roots(&bad_usage), "CA keyUsage lacks keyCertSign");
}

#[test]
fn empty_malformed_and_private_key_bundles_fail_without_echoing_input() {
    let (ca, key) = pem(&ca_params("Good", vec![]));
    let private = key.serialize_pem();
    assert_tls_error(ca_roots("\n \t"), "empty CA bundle");
    for bundle in [
        format!("{private}\n{ca}"),
        format!("{ca}\n{private}"),
        format!("{ca}\nsecret non-PEM input"),
    ] {
        assert_tls_error(
            ca_roots(&bundle),
            "CA bundle must contain only PEM certificates",
        );
    }
    for (suffix, error) in [
        (
            "-----BEGIN CERTIFICATE-----\n",
            "unterminated PEM certificate in CA bundle",
        ),
        (
            "-----BEGIN CERTIFICATE-----\n!secret!\n-----END CERTIFICATE-----",
            "invalid PEM certificate in CA bundle",
        ),
        (
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
            "invalid X.509 CA certificate",
        ),
    ] {
        assert_tls_error(ca_roots(&format!("{ca}\n{suffix}")), error);
    }
}

#[test]
fn assignment_is_the_leaf_subject_not_a_matching_san_alias() {
    let now = Utc::now();
    let ca = RootCa::generate("Issuer", now).unwrap();
    let alias = node_dns_name(OTHER);
    let leaf = ca.issue_node(ASSIGNED, &[&alias], &[], now).unwrap();
    verify_assigned_node(&leaf, ASSIGNED).unwrap();
    assert_tls_error(
        verify_assigned_node(&leaf, OTHER),
        "node subject common name differs from assigned node",
    );
}

#[test]
fn subject_must_have_one_exact_canonical_common_name() {
    let name = node_dns_name(ASSIGNED);
    let mut missing = subject(None);
    missing
        .distinguished_name
        .push(DnType::OrganizationName, name.as_str());
    let mut duplicate = subject(Some(&name));
    // rcgen normally replaces a repeated DnType; use the commonName OID directly.
    duplicate
        .distinguished_name
        .push(DnType::CustomDnType(vec![2, 5, 4, 3]), name.as_str());
    for params in [missing, duplicate] {
        assert_tls_error(
            verify_assigned_node(&identity(&params), ASSIGNED),
            "node subject must have exactly one common name",
        );
    }
    let uppercase = identity(&subject(Some(&name.to_ascii_uppercase())));
    assert_tls_error(
        verify_assigned_node(&uppercase, ASSIGNED),
        "node subject common name differs from assigned node",
    );
}

#[test]
fn local_node_must_not_be_a_ca() {
    let name = node_dns_name(ASSIGNED);
    let ca = identity(&ca_params(&name, vec![]));
    assert_tls_error(
        verify_assigned_node(&ca, ASSIGNED),
        "a CA certificate cannot be a local node identity",
    );
}

#[test]
fn basic_constraints_requires_one_complete_der_sequence() {
    for fields in [
        &[0xff][..],
        &[0x30, 0, 0x05, 0],                      // separate top-level value
        &[0x30, 5, 1, 1, 0xff, 5, 0],             // unexpected nested field
        &[0x30, 4, 1, 1, 0xff],                   // truncated sequence
        &[0x30, 0x81, 3, 1, 1, 0xff],             // nonminimal length
        &[0x30, 3, 1, 1, 1],                      // non-DER TRUE
        &[0x30, 3, 1, 1, 0],                      // explicit DEFAULT FALSE
        &[0x30, 3, 2, 1, 0],                      // path length without cA
        &[0x30, 6, 2, 1, 0, 1, 1, 0xff],          // reversed fields
        &[0x30, 6, 1, 1, 0xff, 1, 1, 0xff],       // duplicate cA
        &[0x30, 6, 1, 1, 0xff, 2, 1, 0xff],       // negative path length
        &[0x30, 7, 1, 1, 0xff, 2, 2, 0, 1],       // nonminimal integer
        &[0x30, 9, 1, 1, 0xff, 2, 1, 0, 2, 1, 0], // duplicate path length
    ] {
        let mut params = subject(Some(&node_dns_name(ASSIGNED)));
        params
            .custom_extensions
            .push(extension(BASIC_CONSTRAINTS, fields));
        assert_role_error(&params, "invalid basicConstraints");
    }
}

#[test]
fn key_usage_requires_one_complete_der_named_bit_list() {
    for value in [
        &[3, 2, 2, 4, 5, 0][..], // separate top-level value
        &[4, 2, 2, 4],           // wrong tag
        &[3, 3, 2, 4],           // truncated string
        &[3, 0x81, 2, 2, 4],     // nonminimal length
        &[3, 1, 0],              // no usages
        &[3, 2, 8, 4],           // invalid unused bit count
        &[3, 2, 2, 5],           // nonzero padding
        &[3, 2, 0, 4],           // trailing zero bits
        &[3, 2, 0, 0],           // no set bits
        &[3, 3, 6, 4, 0x40],     // undefined tenth bit
    ] {
        let mut params = ca_params(&node_dns_name(ASSIGNED), vec![]);
        params.custom_extensions.push(extension(KEY_USAGE, value));
        assert_role_error(&params, "invalid keyUsage");
    }
}

#[test]
fn duplicate_role_extensions_are_rejected() {
    for (oid, value, reason) in [
        (
            BASIC_CONSTRAINTS,
            &[0x30, 0][..],
            "duplicate basicConstraints",
        ),
        (KEY_USAGE, &[3, 2, 7, 0x80], "duplicate keyUsage"),
    ] {
        let mut params = subject(Some(&node_dns_name(ASSIGNED)));
        params.custom_extensions = vec![extension(oid, value), extension(oid, value)];
        assert_role_error(&params, reason);
    }
}

#[test]
fn valid_role_values_preserve_ca_and_node_semantics() {
    let mut ca = subject(Some("Operator"));
    // A positive path length whose magnitude needs a leading sign octet.
    ca.custom_extensions = vec![
        extension(BASIC_CONSTRAINTS, &[0x30, 7, 1, 1, 0xff, 2, 2, 0, 0x80]),
        extension(KEY_USAGE, &[3, 2, 2, 4]),
    ];
    assert_eq!(ca_roots(&pem(&ca).0).unwrap().len(), 1);

    let mut leaf = subject(Some(&node_dns_name(ASSIGNED)));
    leaf.custom_extensions = vec![
        extension(BASIC_CONSTRAINTS, &[0x30, 0]),
        extension(KEY_USAGE, &[3, 3, 7, 8, 0x80]), // keyAgreement and decipherOnly
    ];
    verify_assigned_node(&identity(&leaf), ASSIGNED).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    leaf.custom_extensions.pop();
    assert_role_error(&leaf, "non-CA keyUsage asserts keyCertSign");
}
