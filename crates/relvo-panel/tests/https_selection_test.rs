//! Configuration-level TLS and bound-name invariants; no network or DNS.
use relvo_panel::config::{Config, TlsTermination};
use relvo_panel::serve::compute_public_base;

#[test]
fn only_a_bound_edition_implicitly_selects_native_acme() {
    let mut cfg =
        Config::from_toml("panel_domain = 'Panel.Example.Test.:443'\nlisten = '0.0.0.0:443'")
            .unwrap();
    assert!(!cfg.acme.enabled, "Community HTTPS remains opt-in");
    assert!(cfg.prepare_bound_https().unwrap());
    assert_eq!(cfg.acme.domains, ["panel.example.test"]);
    assert_eq!(cfg.panel_domain, "panel.example.test");
    assert_eq!(cfg.challenge_listener().unwrap().to_string(), "0.0.0.0:80");
    assert_eq!(
        compute_public_base(&cfg).as_deref(),
        Some("https://panel.example.test")
    );
    for local in [
        "",
        "localhost",
        "app.localhost",
        "127.0.0.1:8080",
        "[::1]:8080",
    ] {
        let mut cfg = Config::from_toml(&format!("panel_domain = '{local}'")).unwrap();
        assert!(!cfg.prepare_bound_https().unwrap(), "{local}");
        assert!(!cfg.acme.enabled);
    }
}

#[test]
fn explicit_native_manual_and_proxy_choices_are_unambiguous() {
    let cfg =
        Config::from_toml("panel_domain='Panel.Example.Test.'\n[acme]\nenabled=true").unwrap();
    assert_eq!(cfg.acme.domains, ["panel.example.test"]);
    let mut manual = Config::from_toml(
        "panel_domain='p.example.test'\ntls_cert_path='cert.pem'\ntls_key_path='key.pem'",
    )
    .unwrap();
    assert!(!manual.prepare_bound_https().unwrap());
    assert!(!manual.acme.enabled);
    for base in ["", "public_base_url='https://p.example.test/hidden/'"] {
        let mut proxy = Config::from_toml(&format!("tls_termination='external'\npanel_domain='P.Example.Test.'\nsecret_base_path='/hidden'\n{base}")).unwrap();
        assert!(!proxy.prepare_bound_https().unwrap());
        assert_eq!(
            compute_public_base(&proxy).unwrap(),
            "https://p.example.test/hidden"
        );
    }
    for mode in ["", "tls_termination='auto'"] {
        let mut implicit = Config::from_toml(&format!(
            "panel_domain='p.example.test'\npublic_base_url='https://p.example.test'\n{mode}"
        ))
        .unwrap();
        assert!(implicit.prepare_bound_https().unwrap());
        assert_eq!(implicit.tls_termination, TlsTermination::Auto);
        assert!(implicit.acme.enabled);
        assert_eq!(implicit.acme.domains, ["p.example.test"]);
    }
    assert!(
        Config::from_toml(
            "panel_domain='p.example.test'\ntls_termination='external'\nlisten='0.0.0.0:8080'"
        )
        .is_err()
    );
    assert!(
        Config::from_toml(
            "panel_domain='p.example.test'\ntls_termination='external'\n[acme]\nenabled=true"
        )
        .is_err()
    );
    assert!(Config::from_toml("panel_domain='p.example.test'\nlisten='127.0.0.1:8080'\n[acme]\nenabled=true\nchallenge_listen='127.0.0.1:8080'").is_err());
    assert!(
        Config::from_toml(
            "panel_domain='p.example.test'\n[acme]\nenabled=true\ndomains=['other.example.test']"
        )
        .is_err()
    );
}

#[test]
fn untrusted_or_conflicting_names_cannot_select_an_order_or_plain_http() {
    for host in [
        "a..test",
        "a.test..",
        "-a.test",
        "a.example.test/in",
        "a.example.test@other.test",
        "*.example.test",
        "0x7f.0.0.1",
        "0x7f.0x0.0x0.0x1",
        "a.test:0",
        "a.test?b",
        "https://a.test",
        "a.test#x",
        "a .test",
    ] {
        let mut cfg = Config::from_toml(&format!("panel_domain='{host}'")).unwrap();
        assert!(cfg.prepare_bound_https().is_err(), "{host}");
    }
    for base in [
        "http://p.example.test/hidden",
        "https://other.example.test/hidden",
        "https://p.example.test:9443/hidden",
        "https://p.example.test/hidden?x",
        "https://p.example.test//hidden",
        "https://p.example.test/h/../hidden",
        "https://user@p.example.test/hidden",
    ] {
        let mut cfg = Config::from_toml(&format!(
            "panel_domain='p.example.test'\nsecret_base_path='/hidden'\npublic_base_url='{base}'"
        ))
        .unwrap();
        assert!(cfg.prepare_bound_https().is_err(), "{base}");
    }
    let mut implicit = Config::from_toml(
        "panel_domain='p.example.test'\n[acme]\ndomains=['p.example.test','unbound.example.test']",
    )
    .unwrap();
    assert!(implicit.prepare_bound_https().is_err());
}

#[test]
fn cache_ignores_forged_metadata_and_checks_real_leaf_names_and_expiry() {
    use chrono::{Duration, Utc};
    use relvo_crypto::{ca::RootCa, ed25519};
    use relvo_panel::acme::existing_material;
    #[expect(deprecated, reason = "Relvo selects ring for native/musl builds")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("relvo-acme-validity-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let acme = Config::from_toml("panel_domain='p.example.test'\n[acme]\nenabled=true")
        .unwrap()
        .acme;
    std::fs::write(
        dir.join("cert-meta.json"),
        r#"{"domains":["p.example.test"],"not_after_unix":9999999999}"#,
    )
    .unwrap();
    let now = Utc::now();
    let ca = RootCa::generate("local test CA", now - Duration::days(50)).unwrap();
    let key = ed25519::generate_keypair().unwrap();
    std::fs::write(
        dir.join("key.pem"),
        ed25519::private_key_to_pem(&key).unwrap().as_bytes(),
    )
    .unwrap();
    for (name, age, fresh) in [
        ("p.example.test", 1, true),
        ("p.example.test", 26, false),
        ("p.example.test", 40, false),
        ("p.example.test", -2, false),
        ("unbound.example.test", 1, false),
    ] {
        let leaf = ca
            .issue_node_for_key(
                [2u8; 16],
                &[name],
                &[],
                now - Duration::days(age),
                &key.verifying_key(),
            )
            .unwrap();
        let bundle = dir.join("issued.pem");
        if fresh {
            std::fs::write(dir.join("cert.pem"), leaf.pem()).unwrap();
            assert!(existing_material(&acme, &dir).is_none());
        }
        let mut bytes = leaf.pem().into_bytes();
        bytes.extend_from_slice(ed25519::private_key_to_pem(&key).unwrap().as_bytes());
        std::fs::write(bundle, bytes).unwrap();
        assert_eq!(
            existing_material(&acme, &dir).is_some(),
            fresh,
            "{name}/{age}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}
