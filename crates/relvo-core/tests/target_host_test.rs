use relvo_core::dns::{normalize_target_host, valid_target_host};

#[test]
fn accepts_relative_absolute_and_literal_hosts() {
    for host in ["Relay", "3-Edge.12.Example.", "xn--bcher-kva.example"] {
        assert!(valid_target_host(host), "{host}");
    }
    for host in ["192.0.2.1", "::1", "2001:DB8::1", "::ffff:192.0.2.1"] {
        assert!(valid_target_host(host), "{host}");
    }
}

#[test]
fn validates_internationalized_ascii_labels() {
    assert!(valid_target_host("Relay.XN--BCHER-KVA.example."));
    for host in [
        "xn--a.example",
        "relay.XN--A.",
        "xn----bga.example",
        "xN----bgA.example",
        "ab--cd.xn--ab---epa", // The second label decodes to ab--é.
    ] {
        assert!(!valid_target_host(host), "{host}");
    }
}

#[test]
fn applies_bidi_rules_across_labels_in_both_directions() {
    // xn--4db decodes to Hebrew alef. A numeric-only sibling cannot start a Bidi label.
    for host in ["ab--cd.XN--4DB.example.", "xn--4db.host123"] {
        assert!(valid_target_host(host), "{host}");
    }
    for host in ["123.xn--4db.example", "XN--4DB.example.123."] {
        assert!(!valid_target_host(host), "{host}");
    }
}

#[test]
fn accepts_internal_hyphens_in_ordinary_ascii_labels() {
    for host in ["ab--cd.example", "ab--cd.Xn--bcher-kva.123."] {
        assert!(valid_target_host(host), "{host}");
    }
}

#[test]
fn distinguishes_dns_names_from_ambiguous_ipv4_spellings() {
    for host in [
        "a.b.c.d.e",
        "1.2.3.4.5",
        "1.2.3.4.5.",
        "0x1.0X2.0x3.0X4.0x5",
        "1.2.3.host",
    ] {
        assert!(valid_target_host(host), "{host}");
    }
    for host in ["1.2.3.256", "01.02.03.04", "0x1.0X2.0x3.0X4."] {
        assert!(!valid_target_host(host), "{host}");
    }
}

#[test]
fn enforces_label_and_wire_lengths() {
    let label = "a".repeat(63);
    assert!(valid_target_host(&label));
    assert!(!valid_target_host(&format!("{label}a.example")));
    for name in [
        format!("{label}.{label}.{label}.{}", "b".repeat(61)),
        format!("xn--4db.{label}.{label}.{label}.{}", "b".repeat(53)),
    ] {
        assert_eq!(name.len(), 253);
        for suffix in ["", "."] {
            assert!(valid_target_host(&format!("{name}{suffix}")));
            assert!(!valid_target_host(&format!("{name}b{suffix}")));
        }
    }
}

#[test]
fn normalization_strips_root_dot_and_folds_ascii_case() {
    for (host, expected) in [
        ("Relay.Example.COM.", "relay.example.com"),
        ("RELAY.EXAMPLE.COM", "relay.example.com"),
        ("relay.example.com", "relay.example.com"),
        ("LOCALHOST.", "localhost"),
        ("2001:DB8::1", "2001:db8::1"),
        ("a..b.", "a..b"),
    ] {
        assert_eq!(normalize_target_host(host), expected, "{host}");
    }
    // Normalized spellings validate identically to their canonical forms.
    assert!(valid_target_host("Relay.Example.COM."));
    assert!(valid_target_host("RELAY.EXAMPLE.COM"));
}

#[test]
fn rejects_invalid_names_addresses_and_authorities() {
    for host in [
        "", ".", ".a", "a..b", "a..", "-a", "a-.b", "a_b", "bücher", "a\0b", "a b", "a\n",
    ] {
        assert!(!valid_target_host(host), "{host:?}");
    }
    for host in "https://a a:80 a/b a?q a#f u@a [::1] [::1]:80 ::1%eth0 1:::2 192.0.2.1:80
                 192.0.2.999 192.0.2.1. 1.2.3 012.0.0.1 2130706433 0X7F.0.0.1 0x.1"
        .split_ascii_whitespace()
    {
        assert!(!valid_target_host(host), "{host}");
    }
}
