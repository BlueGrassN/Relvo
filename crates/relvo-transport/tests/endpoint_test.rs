use relvo_transport::registry::validate_builtin_address;
use relvo_transport::{TransportError, TunnelEndpoint};

fn endpoint(scheme: &str, logical: &str) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: scheme.to_owned(),
        endpoint: logical.to_owned(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: std::collections::HashMap::new(),
    }
}

#[test]
fn builtin_addresses_accept_distinct_logical_via_and_tls_names() {
    for (scheme, logical) in [
        ("raw", "[2001:db8::22]:8080"),
        ("tls", "node.invalid:443"),
        ("wss", "wss://node.invalid/stream?version=1"),
        ("cdn_wss", "cdn_wss://edge.invalid/stream"),
    ] {
        let mut target = endpoint(scheme, logical);
        target.via_endpoint = Some("[2001:db8::42]:9443".into());
        if scheme != "raw" {
            target.server_name = Some("certificate.invalid".into());
            target.pinned_spki_sha256 = Some("ab".repeat(32));
        }
        validate_builtin_address(&target).unwrap();
    }
}

#[test]
fn scoped_ipv6_raw_logical_endpoint_accepts_native_zones() {
    for logical in ["[fe80::1%2]:9443", "raw://[fe80::1%vlan.42]:9443"] {
        validate_builtin_address(&endpoint("raw", logical)).unwrap();
    }
}

#[test]
fn scoped_ipv6_via_accepts_native_zones() {
    let mut target = endpoint("tls", "certificate.invalid:443");
    for via in [
        "[fe80::1%2]:9443",
        "[fe80::1%4294967295]:9443",
        "[fe80::1%vlan.42]:9443",
        "[fe80::1%interface-12345]:9443",
    ] {
        target.via_endpoint = Some(via.into());
        validate_builtin_address(&target).unwrap();
    }
}

#[test]
fn scoped_ipv6_rejects_malformed_zones_and_authority_suffixes() {
    for address in [
        "[fe80::1%]:9443",
        "[fe80::1%lo%2]:9443",
        "[fe80::1%4294967296]:9443",
        "[fe80::1%lo:2]:9443",
        "[fe80::1%lo 2]:9443",
        "[fe80::1%.]:9443",
        "[fe80::1%..]:9443",
        #[cfg(target_os = "linux")]
        "[fe80::1%interface-123456]:9443",
        "[fe80::zz%lo]:9443",
        "[192.0.2.1%lo]:9443",
        "node.invalid%lo:9443",
        "[fe80::1%lo]extra:9443",
        "[fe80::1%lo]:",
        "[fe80::1%lo]:+9443",
        "[fe80::1%lo]:0",
        "[fe80::1%lo]:65536",
        "[fe80::1%lo]",
        "user@[fe80::1%lo]:9443",
    ] {
        let logical = endpoint("raw", address);
        let mut via = endpoint("tls", "certificate.invalid:443");
        via.via_endpoint = Some(address.into());
        for target in [logical, via] {
            assert!(
                matches!(
                    validate_builtin_address(&target),
                    Err(TransportError::InvalidEndpoint(_))
                ),
                "{target:?}"
            );
        }
    }
}

#[test]
fn scoped_ipv6_logical_host_requires_a_separate_tls_identity() {
    for scheme in ["tls", "wss", "cdn_wss"] {
        let mut target = endpoint(scheme, "[fe80::1%2]:9443");
        assert!(matches!(
            validate_builtin_address(&target),
            Err(TransportError::InvalidEndpoint(_))
        ));
        target.server_name = Some("certificate.invalid".into());
        validate_builtin_address(&target).unwrap();
    }
}

#[test]
fn rejects_scheme_mismatches_paths_and_invalid_authorities() {
    for (scheme, logical) in [
        ("tls", "node.invalid"),
        ("raw", "node.invalid:0"),
        ("raw", "node.invalid:12/path"),
        ("tls", "wss://node.invalid/path"),
        ("wss", "node.invalid:65536/path"),
        ("cdn_wss", "node.invalid/path#fragment"),
    ] {
        assert!(matches!(
            validate_builtin_address(&endpoint(scheme, logical)),
            Err(TransportError::InvalidEndpoint(_))
        ));
    }
    assert!(matches!(
        validate_builtin_address(&endpoint("other", "node.invalid:443")),
        Err(TransportError::UnsupportedScheme(_))
    ));
}

#[test]
fn validates_via_authority_even_when_logical_endpoint_is_valid() {
    let mut target = endpoint("wss", "node.invalid/stream");
    for via in [
        "",
        "proxy.invalid",
        "proxy.invalid:0",
        "user@proxy:443",
        "proxy:7/x",
    ] {
        target.via_endpoint = Some(via.into());
        assert!(matches!(
            validate_builtin_address(&target),
            Err(TransportError::InvalidEndpoint(_))
        ));
    }
}

#[test]
fn websocket_query_values_do_not_set_the_endpoint_scheme() {
    for scheme in ["wss", "cdn_wss"] {
        let target = endpoint(scheme, "relay.invalid/path?origin=https://other.invalid");
        validate_builtin_address(&target).unwrap();
        assert!(validate_builtin_address(&endpoint(scheme, "wss://wss://other.invalid")).is_err());
    }
    assert!(validate_builtin_address(&endpoint("cdn_wss", "cdn_wss://wss://r.invalid")).is_err());
}

#[test]
fn refuses_to_discard_invalid_authority_fields() {
    for address in [
        "[2001:db8::7]extra:9443",
        "relay..example:443",
        "relay.example:+443",
        "relay.example:",
    ] {
        assert!(validate_builtin_address(&endpoint("wss", address)).is_err());
        let mut target = endpoint("raw", "localhost:443");
        target.via_endpoint = Some(address.to_owned());
        assert!(validate_builtin_address(&target).is_err());
    }
}

#[test]
fn bounds_the_normalized_websocket_request_uri() {
    let prefix = "wss://a.test?x=";
    let mut logical = format!("{prefix}{}", "a".repeat(65_533 - prefix.len()));
    validate_builtin_address(&endpoint("wss", &logical)).unwrap();
    logical.push('a');
    for scheme in ["wss", "cdn_wss"] {
        assert!(validate_builtin_address(&endpoint(scheme, &logical)).is_err());
    }
}

#[test]
fn tls_overrides_are_checked_before_a_rule_is_published() {
    let mut target = endpoint("tls", "node.invalid:443");
    target.pinned_spki_sha256 = Some("xz".repeat(32));
    assert!(validate_builtin_address(&target).is_err());
    target.pinned_spki_sha256 = None;
    target.server_name = Some("bad name".into());
    assert!(validate_builtin_address(&target).is_err());
    target.scheme = "raw".into();
    target.server_name = Some("valid.invalid".into());
    assert!(validate_builtin_address(&target).is_err());
}
